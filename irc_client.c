#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/select.h>
#include <unistd.h>

#include <openssl/x509v3.h>

#include "bot.h"
#include "bot_resolve.h"
#include "ca_certs.h"
#include "utf8_cut.h"

static bool plain_first;  /* a plain link that has not been read from yet (2.5.7) */
static void plain_closed_first(bot_state_t *state);

/* ---- Server refusals (bans / throttles) ----------------------------------
 *
 * A server that refuses the bot says why in a 465 (ERR_YOUREBANNEDCREEP) or
 * 463 (ERR_NOPERMFORHOST) numeric and/or the ERROR line it sends before
 * closing the link.  The parser hands that text to irc_note_refusal(); when
 * the link drops, irc_disconnect() classifies it once and puts a hold on that
 * server_list[] slot, which irc_connect() then skips.
 *
 *   ban wording + stated length  ("Temporary K-line 60 min.", "expires in 2h")
 *        -> held for that long (+IRC_BAN_GRACE), never less than the
 *           throttle backoff for the strike count
 *   ban wording + "permanent"    -> never retried automatically
 *   ban wording alone            -> IRC_BAN_BACKOFF doubling to _MAX: an
 *           unlabelled temporary ban clears by itself, and an unlabelled
 *           permanent one costs one connection attempt a day
 *   "throttled", "too fast", "too many [connections]"
 *        -> IRC_THROTTLE_BACKOFF doubling to _MAX
 *
 * Ban wording is a 465/463, or K-/G-/Z-/D-lined, AKILL, "banned", "not
 * welcome".  Anything else -- ping timeout, KILL, the echo of our own QUIT --
 * is an ordinary disconnect.  The text is server-controlled: it is sanitized
 * (a lone CR/LF would inject IRC commands when 'status' echoes it), bounded,
 * and parsed without overflow.  Holds are runtime-only; 'jump <server>',
 * +server/-server and a restart clear them. */

/* Server text, control bytes (including a lone CR or LF) replaced by '?'. */
static void refusal_sanitize(char *dst, size_t cap, const char *src) {
  size_t n = 0;
  for (const unsigned char *p = (const unsigned char *)src; *p && n + 1 < cap;
       p++)
    dst[n++] = (*p < 0x20 || *p == 0x7f) ? '?' : (char)*p;
  dst[n] = '\0';
}

/* Lower-cased, '-' dropped: "K-Lined", "k-line" and "KLINE" all read "kline". */
static void refusal_fold(char *dst, size_t cap, const char *src) {
  size_t n = 0;
  for (; *src && n + 1 < cap; src++)
    if (*src != '-') dst[n++] = (char)tolower((unsigned char)*src);
  dst[n] = '\0';
}

/* needle at a word start (not preceded by a letter), so "unbanned" and
 * "deadline" do not read as "banned" and "dline".  Returns the position just
 * past the match, or NULL. */
static const char *refusal_find(const char *hay, const char *needle) {
  size_t nl = strlen(needle);
  for (const char *p = strstr(hay, needle); p; p = strstr(p + 1, needle))
    if (p == hay || !isalpha((unsigned char)p[-1])) return p + nl;
  return NULL;
}

/* A length such as "60 min", "2 hours", "1h30m" starting at the first digit
 * within 48 chars of s.  Only a known unit word counts, so a date ("2026/09")
 * or "3 strikes" yields 0 (= unknown).  Digits are clamped while parsing, so
 * hostile input cannot overflow; the result is capped at IRC_BAN_STATED_MAX. */
static long long refusal_parse_duration(const char *s) {
  static const struct { const char *word; long long secs; } units[] = {
    {"s", 1}, {"sec", 1}, {"secs", 1}, {"second", 1}, {"seconds", 1},
    {"m", 60}, {"min", 60}, {"mins", 60}, {"minute", 60}, {"minutes", 60},
    {"h", 3600}, {"hr", 3600}, {"hrs", 3600}, {"hour", 3600}, {"hours", 3600},
    {"d", 86400}, {"day", 86400}, {"days", 86400},
    {"w", 604800}, {"wk", 604800}, {"week", 604800}, {"weeks", 604800},
    {"mo", 2592000}, {"month", 2592000}, {"months", 2592000},
    {"y", 31536000}, {"yr", 31536000}, {"year", 31536000}, {"years", 31536000},
  };
  const char *p = s;
  for (int skipped = 0; *p && !isdigit((unsigned char)*p); p++)
    if (++skipped > 48) return 0;

  long long total = 0;
  for (int pairs = 0; pairs < 4 && isdigit((unsigned char)*p); pairs++) {
    long long n = 0;
    for (; isdigit((unsigned char)*p); p++)
      if (n < 1000000000LL) n = n * 10 + (*p - '0');
    while (*p == ' ') p++;
    char word[12];
    size_t wl = 0;
    for (; isalpha((unsigned char)*p); p++)
      if (wl + 1 < sizeof(word)) word[wl++] = *p;
    word[wl] = '\0';
    long long unit = 0;
    for (size_t i = 0; i < sizeof(units) / sizeof(units[0]); i++)
      if (strcmp(word, units[i].word) == 0) { unit = units[i].secs; break; }
    if (unit == 0) break;
    total += n * unit; /* n < 1e10, unit < 3.2e7: no overflow */
    if (total >= IRC_BAN_STATED_MAX) return IRC_BAN_STATED_MAX;
    while (*p == ' ' || *p == ',') p++;
  }
  return total;
}

static server_block_kind_t refusal_classify(const char *text, bool ban_numeric,
                                            long long *stated_secs) {
  static const char *const ban_words[] = {"kline", "gline",    "zline",
                                          "dline", "akill",    "autokill",
                                          "banned", "not welcome"};
  static const char *const throttle_words[] = {"throttl", "too fast",
                                               "too many"};
  char t[IRC_REFUSAL_LEN];
  refusal_fold(t, sizeof(t), text);
  *stated_secs = 0;

  /* An oper KILL or the echo of our own QUIT carries free text that may say
   * anything; neither is a ban. */
  if (!ban_numeric && (strstr(t, "killed (") || strstr(t, "(quit:")))
    return SB_NONE;

  bool ban = ban_numeric;
  for (size_t i = 0; !ban && i < sizeof(ban_words) / sizeof(ban_words[0]); i++)
    if (refusal_find(t, ban_words[i])) ban = true;
  if (ban) {
    const char *after = refusal_find(t, "temporar");
    if (!after) after = refusal_find(t, "expire");
    if (after) {
      *stated_secs = refusal_parse_duration(after);
      return *stated_secs > 0 ? SB_BANNED_TEMP : SB_BANNED;
    }
    return refusal_find(t, "permanent") ? SB_BANNED_PERM : SB_BANNED;
  }
  for (size_t i = 0; i < sizeof(throttle_words) / sizeof(throttle_words[0]);
       i++)
    if (refusal_find(t, throttle_words[i])) return SB_THROTTLED;
  return SB_NONE;
}

static long long refusal_backoff(long long base, int strikes, long long cap) {
  long long s = base;
  for (int i = 1; i < strikes && s < cap; i++) s *= 2;
  return s < cap ? s : cap;
}

static void refusal_fmt_secs(char *buf, size_t len, long long s) {
  if (s >= 86400)
    usnprintf(buf, len, "%lldd%lldh", s / 86400, (s % 86400) / 3600);
  else if (s >= 3600)
    usnprintf(buf, len, "%lldh%02lldm", s / 3600, (s % 3600) / 60);
  else if (s >= 60 && s % 60)
    usnprintf(buf, len, "%lldm%02llds", s / 60, s % 60);
  else if (s >= 60)
    usnprintf(buf, len, "%lldm", s / 60);
  else
    usnprintf(buf, len, "%llds", s);
}

void irc_note_refusal(bot_state_t *state, const char *text, bool ban_numeric) {
  char clean[IRC_REFUSAL_LEN];
  refusal_sanitize(clean, sizeof(clean), text ? text : "");
  if (ban_numeric) state->irc_refusal_ban = true;
  log_message(L_INFO, state, "[IRC] Server %s: %s\n",
              ban_numeric ? "refused registration" : "ERROR", clean);

  /* A 465 is usually followed by an ERROR; keep both for the classifier.
   * Truncation is harmless: bounded, and the telling words come early.
   * Appended by hand -- an snprintf here trips gcc 8's -Wformat-truncation. */
  const size_t cap = sizeof(state->irc_refusal);
  size_t off = strlen(state->irc_refusal);
  if (off > 0 && off + 3 + 1 < cap) { /* " | " plus >= 1 byte of text */
    memcpy(state->irc_refusal + off, " | ", 3);
    off += 3;
  }
  size_t n = strlen(clean);
  if (n > cap - 1 - off) n = cap - 1 - off;
  memcpy(state->irc_refusal + off, clean, n);
  state->irc_refusal[off + n] = '\0';
}

/* Classify what this link was told, once, as it goes down (irc_disconnect). */
static void irc_apply_refusal(bot_state_t *state) {
  if (state->irc_refusal[0] == '\0' && !state->irc_refusal_ban) return;

  long long stated = 0;
  server_block_kind_t kind =
      refusal_classify(state->irc_refusal, state->irc_refusal_ban, &stated);
  int idx = state->irc_server_idx;
  if (kind != SB_NONE && idx >= 0 && idx < state->server_count) {
    server_block_t *b = &state->server_blocks[idx];
    time_t now = time(NULL);
    if (b->strikes < 32) b->strikes++;

    long long hold = 0;
    if (kind == SB_THROTTLED) {
      hold = refusal_backoff(IRC_THROTTLE_BACKOFF, b->strikes,
                             IRC_THROTTLE_BACKOFF_MAX);
    } else if (kind == SB_BANNED) {
      hold = refusal_backoff(IRC_BAN_BACKOFF, b->strikes, IRC_BAN_BACKOFF_MAX);
    } else if (kind == SB_BANNED_TEMP) {
      /* Honour the stated length, but never redial faster than a throttle
       * would -- a short or misread length must not become a tight loop. */
      long long floor = refusal_backoff(IRC_THROTTLE_BACKOFF, b->strikes,
                                        IRC_BAN_BACKOFF_MAX);
      hold = stated + IRC_BAN_GRACE;
      if (hold < floor) hold = floor;
    }
    b->kind = kind;
    b->until = (kind == SB_BANNED_PERM) ? 0 : now + (time_t)hold;
    usnprintf(b->reason, sizeof(b->reason), "%s", state->irc_refusal);

    char hold_s[32] = "", stated_s[32] = "";
    refusal_fmt_secs(hold_s, sizeof(hold_s), hold);
    refusal_fmt_secs(stated_s, sizeof(stated_s), stated);
    if (kind == SB_BANNED_PERM)
      log_message(L_INFO, state,
                  "[BAN] %s: PERMANENT ban - will not reconnect to it until "
                  "restart, 'jump %s', or re-adding it.\n",
                  state->server_list[idx], state->server_list[idx]);
    else if (kind == SB_BANNED_TEMP)
      log_message(L_INFO, state,
                  "[BAN] %s: temporary ban, server says %s - holding %s "
                  "(strike %d).\n",
                  state->server_list[idx], stated_s, hold_s, b->strikes);
    else
      log_message(L_INFO, state, "[BAN] %s: %s - holding %s (strike %d).\n",
                  state->server_list[idx],
                  kind == SB_THROTTLED ? "throttled" : "banned, no length given",
                  hold_s, b->strikes);
  }
  state->irc_refusal[0] = '\0';
  state->irc_refusal_ban = false;
}

/* 001: this server took us; forget any hold and strike count it had. */
void irc_note_registered(bot_state_t *state) {
  int idx = state->irc_server_idx;
  if (idx < 0 || idx >= state->server_count) return;
  if (state->server_blocks[idx].strikes > 0)
    log_message(L_INFO, state, "[BAN] %s accepted us; hold cleared.\n",
                state->server_list[idx]);
  /* Keep last_dial: the R| pace gap still counts from this attempt if the
   * link is dropped quickly (review IC-4). */
  time_t keep_dial = state->server_blocks[idx].last_dial;
  memset(&state->server_blocks[idx], 0, sizeof(server_block_t));
  state->server_blocks[idx].last_dial = keep_dial;
}

void irc_server_block_clear(bot_state_t *state, int idx) {
  if (idx < 0 || idx >= MAX_SERVERS) return;
  memset(&state->server_blocks[idx], 0, sizeof(server_block_t));
  state->irc_blocked_logged = false;
}

/* "banned 42m", "throttled 55s", "banned, permanent", or "" if eligible. */
void irc_server_block_desc(const bot_state_t *state, int idx, char *buf,
                           size_t len) {
  if (len == 0) return;
  buf[0] = '\0';
  if (idx < 0 || idx >= MAX_SERVERS) return;
  const server_block_t *b = &state->server_blocks[idx];
  if (b->kind == SB_BANNED_PERM) {
    usnprintf(buf, len, "banned, permanent");
    return;
  }
  if (b->kind == SB_WRONG_NET && b->until > time(NULL)) {
    usnprintf(buf, len, "wrong network: %.*s", uprec(b->reason, 40), b->reason);
    return;
  }
  time_t now = time(NULL);
  if (b->kind == SB_NONE || b->until <= now) return;
  char left[32];
  refusal_fmt_secs(left, sizeof(left), (long long)(b->until - now));
  usnprintf(buf, len, "%s %s",
            b->kind == SB_THROTTLED   ? "throttled"
            : b->kind == SB_TLS       ? "TLS refused"
            : b->kind == SB_NEEDS_TLS ? "needs TLS"
                                      : "banned",
            left);
}

/* First slot at or after current_server_index (wrapping) that is not held;
 * -1 when every configured server is refusing us (logged once per episode). */
static int irc_pick_server(bot_state_t *state, time_t now) {
  int n = state->server_count;
  if (n <= 0) return -1;
  int start = state->current_server_index;
  if (start < 0 || start >= n) start = 0;

  time_t soonest = 0;
  if (state->hub_count > 0 && !pool_local_fallback(state)) {
    /* Hub-managed: the first slot in dial order that is free (pool.c). */
    int pick = pool_pick_slot(state, now, &soonest);
    if (pick >= 0) {
      state->irc_blocked_logged = false;
      return pick;
    }
    n = 0; /* every slot held: the report below */
  }
  for (int k = 0; k < n; k++) {
    int i = (start + k) % n;
    const server_block_t *b = &state->server_blocks[i];
    if (b->kind == SB_BANNED_PERM) continue;
    if (b->kind != SB_NONE && b->until > now) {
      if (soonest == 0 || b->until < soonest) soonest = b->until;
      continue;
    }
    state->irc_blocked_logged = false;
    return i;
  }
  if (!state->irc_blocked_logged) {
    state->irc_blocked_logged = true;
    if (soonest) {
      char wait_s[32];
      refusal_fmt_secs(wait_s, sizeof(wait_s), (long long)(soonest - now));
      log_message(L_INFO, state,
                  "[BAN] Every configured server is refusing this bot; next "
                  "attempt in %s.\n", wait_s);
    } else {
      log_message(L_INFO, state,
                  "[BAN] Every configured server has permanently banned this "
                  "bot; not reconnecting to IRC until restarted.\n");
    }
  }
  return -1;
}

/* Bytes of an incomplete line, kept between reads of one connection.  File
 * scope so irc_disconnect can drop them: kept across a reconnect (a ping
 * timeout), a fragment was glued onto the next server's first line. */
static char read_buffer[MAX_BUFFER * 2];
static int buffer_len = 0;
/* After an overlong line was dropped: skip bytes up to the next CRLF so the
 * tail of that line is never parsed as a fresh one (review IC-3). */
static bool discarding_line = false;

/* First CRLF in buf[0..n), or NULL.  Not strstr: a NUL byte from the server
 * must not hide the rest (memmem is not in this build's feature set). */
static char *find_crlf(char *buf, size_t n) {
  for (size_t i = 0; i + 1 < n; i++) {
    char *cr = memchr(buf + i, '\r', n - i);
    if (!cr || (size_t)(cr - buf) + 1 >= n) return NULL;
    if (cr[1] == '\n') return cr;
    i = (size_t)(cr - buf);
  }
  return NULL;
}
#define IRC_IO_TIMEOUT 10 /* s: SO_RCVTIMEO / SO_SNDTIMEO after the dial */
static unsigned link_gen = 0; /* bumped by every irc_disconnect */

void irc_disconnect(bot_state_t *state) {
  irc_dial_abort(state); /* a dial in flight goes with it */
  link_gen++;            /* tells a running line loop its link is gone */
  buffer_len = 0;
  discarding_line = false;
  read_buffer[0] = '\0';
  state->overlong_nick[0] = '\0';
  state->overlong_since = 0;
  /* Last chance for queued lines (a parting PRIVMSG, a restart notice) to go
   * out on whatever credit is left; a write error here already disconnected. */
  if ((state->status & S_CONNECTED) && state->server_fd != -1) {
    sendq_drain(state);
    if (!(state->status & S_CONNECTED) && state->server_fd == -1)
      return;
  }
  irc_apply_refusal(state);
  // Send QUIT first so the server removes the nick immediately.
  // Without this, NAT holds the TCP state and the nick ghosts until ping-timeout.
  if ((state->status & S_CONNECTED) && state->server_fd != -1) {
    const char *quit_msg = "QUIT :bye\r\n";
    if (state->is_ssl && state->ssl) {
      SSL_write(state->ssl, quit_msg, (int)strlen(quit_msg));
    } else {
      send(state->server_fd, quit_msg, strlen(quit_msg), MSG_NOSIGNAL);
    }
  }
  if (state->is_ssl && state->ssl) {
    SSL_shutdown(state->ssl);
    SSL_free(state->ssl);
    state->ssl = NULL;
  }
  if (state->ssl_ctx) {
    SSL_CTX_free(state->ssl_ctx);
    state->ssl_ctx = NULL;
  }
  if (state->server_fd != -1) {
    close(state->server_fd);
    state->server_fd = -1;
  }
  state->status = S_NONE;
  state->is_ssl = false;
  sendq_clear(state);
  isupport_reset(state);
  state->net_check = 0; /* the next link is checked afresh */
  /* 2.5.5 F1: a mask this link never verified is not carried to the next
   * (its own 352 says what the next server shows). */
  if (state->own_mask_held) {
    state->actual_hostname[0] = '\0';
    state->actual_hostname_ts = 0;
    state->own_mask_held = false;
  }
  pool_link_note(state, "down", NULL);
  join_gate_irc_down(state);
  channel_list_reset_status(state);
}

/* True if buf[0..len) is exactly one IRC line: it ends in the "\r\n" every
 * irc_printf format carries, with no CR, LF or NUL anywhere before that. */
static bool irc_is_single_line(const char *buf, int len) {
  if (len < 2 || buf[len - 2] != '\r' || buf[len - 1] != '\n')
    return false;
  for (int i = 0; i < len - 2; i++)
    if (buf[i] == '\r' || buf[i] == '\n' || buf[i] == '\0')
      return false;
  return true;
}

#define A2R_NOT_A_REPLY (-2)
static int a2r_seal_reply(bot_state_t *state, const char *line, int len);
static int irc_send_line(bot_state_t *state, const char *buffer, int len);

int irc_printf(bot_state_t *state, const char *format, ...) {
  if (!(state->status & S_CONNECTED) && !state->dcc_reply) return -1;
  char buffer[MAX_BUFFER];
  va_list args;
  va_start(args, format);
  int len = vusnprintf(buffer, sizeof(buffer), format, args);
  va_end(args);
  if (len < 0) return -1;
  /* One command per call, always.  Commands are filtered where they arrive;
   * this is the backstop for every other value that reaches a format (hub
   * data, config, getlog replays).  A line vsnprintf had to truncate has lost
   * its terminator, so it is refused too rather than sent half-formed. */
  if (len >= (int)sizeof(buffer) || !irc_is_single_line(buffer, len)) {
    int verb = (int)strcspn(buffer, " \r\n");
    log_message(L_INFO, state,
                "[IRC] Refused to send %.*s line: embedded line break or no "
                "terminator\n", verb > 16 ? 16 : verb, buffer);
    return -1;
  }
  if (state->a2r.active) {
    int r = a2r_seal_reply(state, buffer, len);
    if (r != A2R_NOT_A_REPLY) {
      /* the reply went out sealed: its plaintext is not left on the stack
       * (review 2026-10-25 L1) */
      secure_wipe(buffer, (size_t)len);
      return r;
    }
  }
  return irc_send_line(state, buffer, len);
}

/* While a ~A2S command runs (state->a2r), its replies -- "PRIVMSG <asker>
 * :<text>" or NOTICE -- leave as ~A2R frames: "<seq>:<more>:<text>" sealed
 * under the command's reply key, the text cut into A2R_TEXT_MAX-byte pieces
 * (not inside a UTF-8 sequence) with more = 1 on all but the last.  CTCP
 * stays plain: the DCC offer has to reach the client's own DCC code.  If a
 * piece cannot be sealed the rest of the reply is dropped, never sent plain.
 * Returns A2R_NOT_A_REPLY for any other line, else the last send's result. */
static int a2r_seal_reply(bot_state_t *state, const char *line, int len) {
  const char *verb = strncmp(line, "PRIVMSG ", 8) == 0  ? "PRIVMSG"
                     : strncmp(line, "NOTICE ", 7) == 0 ? "NOTICE"
                                                         : NULL;
  if (!verb) return A2R_NOT_A_REPLY;
  size_t vl = strlen(verb) + 1, nl = strlen(state->a2r.nick);
  size_t head = vl + nl + 2; /* "VERB " nick " :" */
  if ((size_t)len < head + 2 || memcmp(line + vl, state->a2r.nick, nl) != 0 ||
      memcmp(line + vl + nl, " :", 2) != 0)
    return A2R_NOT_A_REPLY;
  const char *text = line + head;
  size_t tlen = (size_t)len - head - 2; /* without the "\r\n" */
  if (tlen > 0 && text[0] == '\001') return A2R_NOT_A_REPLY;

  int ret = -1;
  size_t off = 0;
  do {
    size_t cut = tlen - off;
    if (cut > A2R_TEXT_MAX) {
      cut = A2R_TEXT_MAX;
      while (cut > 1 && ((unsigned char)text[off + cut] & 0xC0) == 0x80)
        cut--;
    }
    unsigned char pt[A2R_PT_MAX], frame[A2R_PT_MAX + A2R_OVERHEAD];
    int hl = usnprintf((char *)pt, sizeof(pt), "%lu:%d:", state->a2r.seq,
                      off + cut < tlen ? 1 : 0);
    int fl = -1;
    if (hl > 0 && (size_t)hl + cut <= sizeof(pt)) {
      memcpy(pt + hl, text + off, cut);
      fl = crypto_reply_seal(state->a2r.key, state->a2r.aad, state->a2r.aad_len,
                             pt, (size_t)hl + cut, frame, sizeof(frame));
    }
    secure_wipe(pt, sizeof(pt));
    char *b64 = fl > 0 ? base64_encode(frame, fl) : NULL;
    if (!b64) {
      log_message(L_INFO, state, "[CMD] Could not seal a reply to %s; the rest "
                                 "of it is dropped\n", state->a2r.nick);
      return -1;
    }
    char out[640];
    int ol = usnprintf(out, sizeof(out), "%s %s :~A2R %s\r\n", verb,
                      state->a2r.nick, b64);
    free(b64);
    if (ol <= 0 || ol >= (int)sizeof(out)) return -1;
    ret = irc_send_line(state, out, ol);
    if (ret < 0) return ret; /* link gone: the rest could not be sent either */
    state->a2r.seq++;
    off += cut;
  } while (off < tlen);
  return ret;
}

/* True when a finished IRC line's command is PING or PONG -- the keepalive
 * chatter HIDEPINGPONG keeps out of the RAW log.  Handles both directions:
 * our own "PING :<token>" and a server's prefixed ":irc.example.net PONG ...".
 * A CTCP PING rides inside PRIVMSG, so it is never matched here. */
static bool irc_line_is_keepalive(const char *line) {
  if (!line) return false;
  while (*line == ' ') line++;
  if (*line == ':') { /* skip a ":prefix " source */
    while (*line && *line != ' ') line++;
    while (*line == ' ') line++;
  }
  if (strncasecmp(line, "PING", 4) != 0 && strncasecmp(line, "PONG", 4) != 0)
    return false;
  /* Exact verb only, so a command merely starting with those letters stays
   * logged. */
  return line[4] == ' ' || line[4] == ':' || line[4] == '\r' ||
         line[4] == '\0';
}

/* One finished line to the server -- or down a DCC chat, for a reply to a
 * command that came from one (dcc_divert_reply), even while the IRC link is
 * down. */
static int irc_send_line(bot_state_t *state, const char *buffer, int len) {
  if (dcc_divert_reply(state, buffer, len)) return len;
  if (!(state->status & S_CONNECTED)) return -1;
  return sendq_enqueue(state, buffer, len);
}

/* The write itself, for a line the send queue has decided may go now.  A
 * write error drops the link (which also empties the queue). */
int irc_write_raw(bot_state_t *state, const char *buffer, int len) {
  if (!(state->status & S_CONNECTED)) return -1;
  if (!HIDEPINGPONG || !irc_line_is_keepalive(buffer))
    log_raw(state, "[RAW_SEND] ", buffer);
  if (state->is_ssl) {
    ERR_clear_error(); /* SSL_get_error reads the thread's queue (IC-8) */
    int sent = SSL_write(state->ssl, buffer, len);
    if (sent <= 0) {
      ERR_print_errors_fp(stderr);
      log_message(L_INFO, state,
                  "[INFO] Lost connection to server (SSL write error).\n");
      sendq_clear(state); /* BB-1: not one more timeout per queued line in irc_disconnect's drain */
      irc_disconnect(state);
      return -1;
    }
    return sent;
  } else {
    int total_sent = 0;
    while (total_sent < len) {
      ssize_t sent = write(state->server_fd, buffer + total_sent,
                           (size_t)(len - total_sent));
      if (sent <= 0) {
        if (errno == EINTR) continue;
        log_message(L_INFO, state,
                    "[INFO] Lost connection to server (write error).\n");
        if (plain_first && !state->irc_attempt_ok) plain_closed_first(state);
        plain_first = false;
        sendq_clear(state); /* BB-1: as above */
        irc_disconnect(state);
        return -1;
      }
      total_sent += (int)sent;
    }
    return total_sent;
  }
}

/* Review 16: the IRC dial in flight.  irc_connect picks the server and
 * starts it: each address of the server's port (the one the admin stored,
 * else 6667; IC-6: no 6697 fallback) gets a non-blocking connect, and port
 * 6697 (TLS) then a
 * non-blocking handshake, both driven from the main loop (irc_dial_fill_fds,
 * irc_dial_process) and bounded per step (irc_dial_tick: 10 s a connect, 15 s TLS).
 * The blocking connect froze the bot up to 10 s per dead address, and the
 * blocking SSL_connect had no bound at all.  server_fd stays -1 until the
 * link is up, so nothing else sees a half-open one.  Name resolution runs on
 * a resolver thread (bot_resolve.c, 2.5.7): the dial waits for its answer with
 * g_dial.rid set, bounded by BOT_RESOLVE_WAIT_SECS; an address literal needs no
 * lookup and is answered on the spot. */
#define IRC_DIAL_TIMEOUT 10 /* the connect, per address */
#define IRC_TLS_TIMEOUT 15  /* the TLS handshake (the Rust bot's bound too) */
static struct {
  int fd;                    /* -1: no dial in flight */
  bool tls;                  /* in the TLS handshake (else the connect) */
  bool want_read;            /* the handshake waits for input, else output */
  bool have_cas;             /* CA certificates were loaded for the check */
  time_t started;            /* of the current step */
  int flags;                 /* fcntl flags before O_NONBLOCK */
  char host[256];
  char port_cfg[16];
  const char *ports[3];
  int port_idx;
  struct addrinfo *res, *ai; /* the port's addresses, the next to try */
  uint64_t rid;              /* the port's name lookup on a resolver thread, 0 = none */
  struct sockaddr_storage vhost;
  int vhost_family;
  int fam_skip, fam_ok; /* this port's addresses outside / in the vhost's family */
  /* 2.5.7: the TLS setting of the slot being dialed, and what this attempt's
   * refusals add up to */
  slot_tls_t tlsm;
  int slot;                          /* the slot dialed, -1 for a jump outside the list */
  char entry[POOL_UUID_LEN + 1];     /* its pool entry (reports), "" = none */
  int tls_refused;                   /* addresses whose TLS failed or was refused this attempt */
  char tls_reason[POOL_TLS_REASON_MAX + 1]; /* the last one's reason */
} g_dial = {.fd = -1, .slot = -1};

static void dial_connected(bot_state_t *state);
static void dial_tls_step(bot_state_t *state);
static void dial_up(bot_state_t *state, bool tls);

/* Close the address in flight (and its half-done TLS session). */
static void dial_drop(bot_state_t *state) {
  if (g_dial.tls) {
    SSL_free(state->ssl);
    state->ssl = NULL;
    SSL_CTX_free(state->ssl_ctx);
    state->ssl_ctx = NULL;
  }
  if (g_dial.fd >= 0) close(g_dial.fd);
  g_dial.fd = -1;
  g_dial.tls = false;
}

static void dial_next(bot_state_t *state);
static void dial_attempt_end(bot_state_t *state);

/* The addresses of the port now in g_dial.ports[port_idx]: a literal at once,
 * a name on a resolver thread.  True = g_dial.res / ai are set (NULL when the
 * lookup failed, as before); false = the answer is awaited (g_dial.rid). */
static bool dial_resolve_begin(bot_state_t *state) {
  const char *port = g_dial.ports[g_dial.port_idx];
  g_dial.res = g_dial.ai = NULL;
  if (bot_resolve_literal(g_dial.host)) {
    if (bot_resolve_numeric(g_dial.host, port, &g_dial.res) != 0) g_dial.res = NULL;
    g_dial.ai = g_dial.res;
    return true;
  }
  g_dial.rid = bot_resolve_start(BOT_RESOLVE_IRC, g_dial.host, port);
  if (!g_dial.rid) {
    log_message(L_INFO, state, "[WARN] Cannot start a lookup of %s: skipped\n", g_dial.host);
    return true;
  }
  g_dial.started = time(NULL);
  return false;
}

/* The resolver's answer for the port in flight, or its bound: on with the
 * dial.  Called every tick. */
static void dial_resolve_poll(bot_state_t *state) {
  if (!g_dial.rid) return;
  int rc = 0;
  struct addrinfo *res = NULL;
  int got = bot_resolve_take(g_dial.rid, &rc, &res);
  if (got == 0) {
    if (time(NULL) - g_dial.started <= BOT_RESOLVE_WAIT_SECS) return;
    bot_resolve_cancel(g_dial.rid);
    log_message(L_INFO, state, "[WARN] DNS lookup of %s timed out after %d seconds.\n",
                g_dial.host, BOT_RESOLVE_WAIT_SECS);
  } else if (got == 1 && rc == 0) {
    g_dial.res = res;
    g_dial.ai = res;
  }
  /* a failed lookup: no addresses, the next port or the end of the attempt */
  g_dial.rid = 0;
  dial_next(state);
}

/* The slot's TLS setting is still the one this dial used (a pool or setting push
 * during the dial may have corrected it: a hold would belong to the old one). */
static bool dial_setting_unchanged(const bot_state_t *state, int idx) {
  if (idx < 0 || idx >= state->server_count) return true;
  char h[POOL_HOST_MAX + 1];
  int p = 0;
  if (!pool_hostport_parse(state->server_list[idx], h, sizeof(h), &p)) return true;
  slot_tls_t cur;
  pool_slot_tls(state, idx, h, p, &cur);
  return pool_tls_sig(&cur) == pool_tls_sig(&g_dial.tlsm);
}

/* The attempt is over with no link: when TLS failed or was refused on any
 * address, the slot is held (300 s, doubling to an hour per strike; cleared
 * by the next 001), so a bad certificate is not redialed fast. */
static void dial_attempt_end(bot_state_t *state) {
  if (g_dial.tls_refused <= 0) return;
  /* the slot as the list is now: a pool or order push during the dial moved it
   * (servers_rebuild follows irc_server_idx; -1 = a one-off dial, no slot) */
  int idx = g_dial.slot >= 0 ? state->irc_server_idx : -1;
  int n = g_dial.tls_refused;
  g_dial.tls_refused = 0;
  if (idx < 0 || idx >= state->server_count) return;
  if (!dial_setting_unchanged(state, idx)) return; /* corrected during the dial: no hold */
  server_block_t *b = &state->server_blocks[idx];
  int strikes = b->kind == SB_TLS && b->strikes < 32 ? b->strikes + 1 : 1;
  long long hold = TLS_HOLD_BASE;
  for (int i = 1; i < strikes && hold < TLS_HOLD_MAX; i++) hold *= 2;
  if (hold > TLS_HOLD_MAX) hold = TLS_HOLD_MAX;
  b->kind = SB_TLS;
  b->tls_sig = pool_tls_sig(&g_dial.tlsm);
  b->strikes = strikes;
  b->until = time(NULL) + (time_t)hold;
  usnprintf(b->reason, sizeof(b->reason), "%s", g_dial.tls_reason);
  char hs[32];
  refusal_fmt_secs(hs, sizeof(hs), hold);
  log_message(L_INFO, state,
              "[WARN] %s: TLS failed on %d address%s (%s): skipped for %s (strike %d)\n",
              state->server_list[idx], n, n == 1 ? "" : "es", g_dial.tls_reason, hs, strikes);
}

/* Start a connect to the next address that takes one, resolving the next
 * port when this one's run out; nothing left: the attempt is over.  A name
 * waiting for its lookup returns with g_dial.rid set; dial_resolve_poll goes on. */
static void dial_next(bot_state_t *state) {
  for (;;) {
    while (g_dial.ai) {
      struct addrinfo *p = g_dial.ai;
      g_dial.ai = p->ai_next;
      if (g_dial.vhost_family != AF_UNSPEC && p->ai_family != g_dial.vhost_family) {
        g_dial.fam_skip++;
        continue;
      }
      g_dial.fam_ok++;
      int sockfd = socket(p->ai_family, p->ai_socktype, p->ai_protocol);
      if (sockfd < 0) continue;
      if (g_dial.vhost_family != AF_UNSPEC) {
        socklen_t addr_len = (g_dial.vhost_family == AF_INET) ? sizeof(struct sockaddr_in)
                                                              : sizeof(struct sockaddr_in6);
        if (bind(sockfd, (struct sockaddr *)&g_dial.vhost, addr_len) < 0) {
          log_message(L_INFO, state, "[WARN] Failed to bind VHOST %s: %s\n",
                      state->vhost, strerror(errno));
          close(sockfd);
          continue;
        }
      }
      g_dial.flags = fcntl(sockfd, F_GETFL, 0);
      if (g_dial.flags < 0 || fcntl(sockfd, F_SETFL, g_dial.flags | O_NONBLOCK) < 0) {
        close(sockfd);
        continue;
      }
      int r = connect(sockfd, p->ai_addr, p->ai_addrlen);
      if (r == 0 || errno == EINPROGRESS) {
        g_dial.fd = sockfd;
        g_dial.tls = false;
        g_dial.started = time(NULL);
        if (r == 0) dial_connected(state); /* connected at once (rare) */
        return;
      }
      close(sockfd);
    }
    if (g_dial.res) freeaddrinfo(g_dial.res);
    g_dial.res = NULL;
    /* 2.5.5 C6: a vhost of one family and a server with addresses only in
     * the other would otherwise end the attempt with no word at all. */
    if (g_dial.port_idx >= 0 && g_dial.fam_skip > 0 && g_dial.fam_ok == 0)
      log_message(L_INFO, state, "[WARN] %s:%s has no %s address for VHOST %s: skipped\n",
                  g_dial.host, g_dial.ports[g_dial.port_idx],
                  g_dial.vhost_family == AF_INET6 ? "IPv6" : "IPv4", state->vhost);
    g_dial.fam_skip = g_dial.fam_ok = 0;
    if (++g_dial.port_idx >= 3 || !g_dial.ports[g_dial.port_idx]) {
      dial_attempt_end(state);
      return;
    }
    log_message(L_INFO, state, "[INFO] Attempting to connect to %s:%s...\n",
                g_dial.host, g_dial.ports[g_dial.port_idx]);
    if (!dial_resolve_begin(state)) return; /* the lookup's answer starts the connects */
  }
}

void irc_connect(bot_state_t *state) {
  if (state->server_fd != -1 || g_dial.fd >= 0 || g_dial.rid) return;
  time_t attempt_now = time(NULL);
  /* 'jump <host>' to a host outside a hub-managed bot's pool: once, no slot. */
  bool once = state->jump_once[0] != '\0';
  int jumped = state->jump_slot1 - 1; /* 'jump <server>': that slot, once */
  state->jump_slot1 = 0;
  if (jumped >= state->server_count) jumped = -1;
  /* The last attempt never registered (refused, unreachable, dropped before
   * 001): the load-based pick passes over that slot for POOL_FAIL_AVOID. */
  if (!state->irc_attempt_ok && state->irc_server_idx >= 0 &&
      state->irc_server_idx < state->server_count && state->last_irc_attempt &&
      state->server_blocks[state->irc_server_idx].last_fail < state->last_irc_attempt)
    state->server_blocks[state->irc_server_idx].last_fail = attempt_now;
  /* Hub-managed: hub first, then IRC.  After start the bot waits up to
   * HUB_SYNC_WAIT for its hub's config (channels, bans, trusted bots, the
   * pool and its R| server order, all current before the first JOIN) --
   * only while a hub link is coming up or up, or the round's next hub is
   * about to be dialed: a bot whose hubs all fail must not stay off IRC
   * (test_80 restart storm).  2.5.5: the hub's pool with no R| yet waits
   * too -- a bot added a moment ago gets its first config before the hubs
   * computed its order (2 s debounce), and dialing by HRW then could put a
   * host over maxperhost before the order says so. */
  if (state->hub_count > 0 && !once && jumped < 0 && state->server_count > 0 &&
      (!state->hub_cfg_synced || (state->pool_count > 0 && !state->pool_order_known)) &&
      attempt_now - state->bot_start_time < HUB_SYNC_WAIT &&
      (state->hub_connecting || state->hub_connected || state->hub_retry_delay == 0))
    return;
  /* Before each dial: with an order, the bot's turn -- slot k of m bots of
   * this host that share a first server dials only at a second t with
   * t % (m * gap) == k * gap (one host, one clock: two of them never dial
   * closer than the gap); alone in its group (most bots) at once.  With no
   * order: while a hub link is up or coming up (an older hub sends none;
   * a new one's is on its way) the old 0..5 s jitter; with no hub link at
   * all a random 0..29 s, so bots of one host that start together do not
   * burst one server.  A new order clears a wait drawn before it. */
  /* A bot move (D6, RPL-2) keeps the slot wait and the pace gap: one host's
   * bots moved to the same server dial a gap apart.  An operator `jump`
   * stays immediate.  A moved bot's pending slot is kept while it waits. */
  bool moved = jumped >= 0 && state->jump_why && strcmp(state->jump_why, "move") == 0;
  if (state->hub_count > 0 && !once && (jumped < 0 || moved) && state->server_count > 0) {
    if (!state->pool_dial_at) {
      int wait = 0;
      if (state->pool_order_known) {
        const pool_order_t *o = &state->pool_order;
        if (o->slots > 1 && o->gap > 0) {
          long long period = (long long)o->slots * o->gap;
          long long at = (long long)attempt_now % period;
          wait = (int)(((long long)o->slot * o->gap - at + period) % period);
        }
      } else {
        wait = state->hub_connected || state->hub_connecting ? rand() % POOL_DIAL_JITTER
                                                             : rand() % POOL_NO_ORDER_JITTER;
      }
      state->pool_dial_at = attempt_now + (time_t)wait;
      if (state->pool_dial_at > attempt_now) {
        if (moved) state->jump_slot1 = jumped + 1;
        return;
      }
    } else if (attempt_now < state->pool_dial_at) {
      if (moved) state->jump_slot1 = jumped + 1;
      return;
    }
    state->pool_dial_at = 0;
  }
  if (moved && state->hub_count > 0 && state->pool_order_known && state->pool_order.gap > 0) {
    const server_block_t *mb = &state->server_blocks[jumped];
    if (mb->last_dial && attempt_now - mb->last_dial < state->pool_order.gap) {
      state->jump_slot1 = jumped + 1; /* the pace gap: try again at the next tick */
      return;
    }
  }
  int pick = once ? -1 : jumped >= 0 ? jumped : irc_pick_server(state, attempt_now);
  if (pick < 0 && !once) {
    /* Hub-managed with nothing to dial (server pool plan §5.6): stay linked
     * to the hub and wait; servers_rebuild logged the start, this repeats it
     * hourly. */
    if (state->hub_count > 0 && state->server_count == 0 &&
        attempt_now - state->pool_idle_warned >= POOL_IDLE_WARN_EVERY) {
      state->pool_idle_warned = attempt_now;
      log_message(L_INFO, state,
                  state->pool_known
                      ? "[POOL] Network %s: no usable server, waiting for one\n"
                      : "[POOL] Waiting for the hub's server pool before connecting to IRC\n",
                  POOL_DEFAULT_NET);
    }
    return; /* everything held; irc_pick_server logged why */
  }
  pool_dial_why(state, pick, once, jumped, attempt_now);
  state->irc_attempt_ok = false; /* set again by 001 */
  if (!once) state->current_server_index = pick;
  state->irc_server_idx = pick;
  /* Counted as on this entry before the dial, so other bots picking now see
   * it (plan §5.3). */
  pool_link_note(state, "connecting", pick >= 0 ? state->dial_uuid[pick] : "");
  if (pick >= 0) state->server_blocks[pick].last_dial = attempt_now; /* the pace gap */
  state->last_irc_attempt = attempt_now;
  state->irc_refusal[0] = '\0';
  state->irc_refusal_ban = false;
  state->nick_refused[0] = '\0'; /* another server may take the target nick */

  char server_str[POOL_HOST_MAX + 16];
  usnprintf(server_str, sizeof(server_str), "%s",
           once ? state->jump_once : state->server_list[state->current_server_index]);
  state->jump_once[0] = '\0';

  /* host[:port], or [v6] / [v6]:port: a bracketed literal's own ':'s are not
   * the port separator, and getaddrinfo wants it without the brackets. */
  char *host = server_str;
  char *port_from_config = NULL;
  if (server_str[0] == '[') {
    char *rb = strchr(server_str, ']');
    if (rb) {
      if (rb[1] == ':') port_from_config = rb + 2;
      *rb = '\0';
      host = server_str + 1;
    }
  } else {
    port_from_config = strrchr(server_str, ':');
    if (port_from_config) {
      *port_from_config = '\0';
      port_from_config++;
    }
  }
  if (port_from_config && !*port_from_config) port_from_config = NULL;

  /* IC-6: the admin's port, else 6667; never another port behind it */
  memset(g_dial.ports, 0, sizeof(g_dial.ports));
  if (port_from_config) {
    usnprintf(g_dial.port_cfg, sizeof(g_dial.port_cfg), "%s", port_from_config);
    g_dial.ports[0] = g_dial.port_cfg;
  } else {
    g_dial.ports[0] = "6667";
  }
  if (strlen(host) >= sizeof(g_dial.host)) { /* > POOL_HOST_MAX: never from a valid entry */
    log_message(L_INFO, state, "[WARN] Server name too long; skipped.\n");
    /* move on, or irc_pick_server picks this same slot every attempt (IC-5) */
    if (!once) state->current_server_index++;
    return;
  }
  memcpy(g_dial.host, host, strlen(host) + 1);
  /* 2.5.7: how this slot is dialed (its J| record; none: 6697 "checking", any
   * other port plain), and the pool entry reports are about */
  g_dial.slot = once ? -1 : pick;
  pool_slot_tls(state, g_dial.slot, g_dial.host, atoi(g_dial.ports[0]), &g_dial.tlsm);
  g_dial.entry[0] = '\0';
  if (!once && pick >= 0 && pool_entry_of_slot(state, pick))
    usnprintf(g_dial.entry, sizeof(g_dial.entry), "%s", state->dial_uuid[pick]);
  g_dial.tls_refused = 0;
  g_dial.tls_reason[0] = '\0';

  g_dial.vhost_family = AF_UNSPEC;
  memset(&g_dial.vhost, 0, sizeof(g_dial.vhost));
  if (state->vhost[0] != '\0' && strcasecmp(state->vhost, "NULL") != 0) {
      struct sockaddr_in *v4 = (struct sockaddr_in *)&g_dial.vhost;
      struct sockaddr_in6 *v6 = (struct sockaddr_in6 *)&g_dial.vhost;

      if (inet_pton(AF_INET, state->vhost, &v4->sin_addr) == 1) {
          g_dial.vhost_family = AF_INET;
          v4->sin_family = AF_INET;
          v4->sin_port = 0;
      } else if (inet_pton(AF_INET6, state->vhost, &v6->sin6_addr) == 1) {
          g_dial.vhost_family = AF_INET6;
          v6->sin6_family = AF_INET6;
          v6->sin6_port = 0;
      } else {
          log_message(L_INFO, state, "[WARN] Invalid VHOST IP '%s'. Ignoring.\n", state->vhost);
      }
  }

  g_dial.port_idx = -1;
  g_dial.res = g_dial.ai = NULL;
  g_dial.rid = 0;
  g_dial.fam_skip = g_dial.fam_ok = 0;
  dial_next(state);
  if (!once) state->current_server_index++;
}

/* The CA certificates the server's chain is checked against: the one rule of
 * ca_certs.c (the host's list, never one of our own), the same list the
 * updater trusts.  False when none could be loaded -- every server then reads
 * as unverified. */
static bool tls_load_cas(SSL_CTX *ctx) {
  return ca_load_store(SSL_CTX_get_cert_store(ctx)) > 0;
}

/* The names a certificate carries (DNS subject alternative names, else the
 * common name), space separated, for the log and the report.  Printable
 * only: pool_tls_clean_names keeps just host-name characters. */
static void cert_names(X509 *cert, char *out, size_t cap) {
  out[0] = '\0';
  if (!cert || cap == 0) return;
  char raw[512];
  size_t n = 0;
  raw[0] = '\0';
  GENERAL_NAMES *sans = X509_get_ext_d2i(cert, NID_subject_alt_name, NULL, NULL);
  if (sans) {
    for (int i = 0; i < sk_GENERAL_NAME_num(sans) && n + 70 < sizeof(raw); i++) {
      const GENERAL_NAME *g = sk_GENERAL_NAME_value(sans, i);
      if (g->type != GEN_DNS || !g->d.dNSName) continue;
      const unsigned char *d = ASN1_STRING_get0_data(g->d.dNSName);
      int dl = ASN1_STRING_length(g->d.dNSName);
      if (!d || dl <= 0 || dl > 64) continue;
      n += (size_t)usnprintf(raw + n, sizeof(raw) - n, "%s%.*s", n ? " " : "", dl, (const char *)d);
    }
    GENERAL_NAMES_free(sans);
  }
  if (!n) {
    char cn[128];
    X509_NAME *sn = X509_get_subject_name(cert);
    if (sn && X509_NAME_get_text_by_NID(sn, NID_commonName, cn, sizeof(cn)) > 0)
      usnprintf(raw, sizeof(raw), "%s", cn);
  }
  char clean[POOL_TLS_NAMES_MAX + 1];
  pool_tls_clean_names(raw, clean, sizeof(clean));
  usnprintf(out, cap, "%s", clean);
}

/* What the certificate check says of the handshake that just finished. */
typedef struct {
  bool ok;     /* a certificate, a CA list, a good chain, the right name */
  bool noca;   /* no CA certificates on this host: neither good nor bad */
  char reason[POOL_TLS_REASON_MAX + 1];
  char names[POOL_TLS_NAMES_MAX + 1];
} tls_verdict_t;

static void tls_verdict(bot_state_t *state, bool have_cas, tls_verdict_t *v) {
  memset(v, 0, sizeof(*v));
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
  X509 *cert = SSL_get1_peer_certificate(state->ssl);
#else
  X509 *cert = SSL_get_peer_certificate(state->ssl);
#endif
  long vr = SSL_get_verify_result(state->ssl);
  v->ok = cert && have_cas && vr == X509_V_OK;
  v->noca = cert && !have_cas;
  usnprintf(v->reason, sizeof(v->reason), "%s",
            !cert ? "no certificate"
            : !have_cas ? (ca_choice()->src == CA_SRC_EXPLICIT_BAD ? "SSL_CERT_FILE is not usable"
                                                                   : "no CA certificates on this host")
                        : X509_verify_cert_error_string(vr));
  cert_names(cert, v->names, sizeof(v->names));
  X509_free(cert);
}

/* One address's TLS failed or was refused: counted, and when TLS_ADDR_MAX
 * have gone the attempt's other addresses are not tried. */
static void dial_tls_refused(bot_state_t *state, const char *reason) {
  g_dial.tls_refused++;
  usnprintf(g_dial.tls_reason, sizeof(g_dial.tls_reason), "%s", reason);
  dial_drop(state);
  if (g_dial.tls_refused >= TLS_ADDR_MAX) g_dial.ai = NULL;
  dial_next(state);
}

/* The connect finished: a TLS slot starts its handshake, any other is up. */
static void dial_connected(bot_state_t *state) {
  if (g_dial.tlsm.mode == POOL_TLS_OFF) {
    dial_up(state, false);
    return;
  }
  state->ssl_ctx = SSL_CTX_new(TLS_client_method());
  if (state->ssl_ctx) {
    /* the handshake always completes; verify is enforced after it, before a
     * byte of IRC is sent (dial_tls_step), so the reason and the names can
     * be reported either way */
    SSL_CTX_set_verify(state->ssl_ctx, SSL_VERIFY_NONE, NULL);
    g_dial.have_cas = tls_load_cas(state->ssl_ctx);
  }
  state->ssl = state->ssl_ctx ? SSL_new(state->ssl_ctx) : NULL;
  bool name_ok = false;
  if (state->ssl) {
    /* the name the certificate must carry: an address literal as an IP SAN,
     * else a host name (sent as SNI too) */
    unsigned char ipbuf[16];
    bool is_ip = inet_pton(AF_INET, g_dial.host, ipbuf) == 1 ||
                 inet_pton(AF_INET6, g_dial.host, ipbuf) == 1;
    /* a name that could not be set leaves nothing to check the certificate
     * against: the slot is refused, never dialed unchecked */
    if (is_ip) {
      name_ok = X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(state->ssl), g_dial.host) == 1;
    } else {
      name_ok = SSL_set_tlsext_host_name(state->ssl, g_dial.host) == 1 &&
                SSL_set1_host(state->ssl, g_dial.host) == 1;
      /* a certificate with only a common name (no SAN) does not pass: the
       * subject is never consulted, as the Rust bot's check does */
      SSL_set_hostflags(state->ssl, X509_CHECK_FLAG_NEVER_CHECK_SUBJECT);
    }
  }
  if (!state->ssl || !name_ok || SSL_set_fd(state->ssl, g_dial.fd) != 1) {
    g_dial.tls = true; /* so dial_drop frees what was made */
    dial_tls_refused(state, "TLS could not start");
    return;
  }
  g_dial.tls = true;
  g_dial.started = time(NULL);
  dial_tls_step(state);
}

/* One non-blocking step of the TLS handshake. */
static void dial_tls_step(bot_state_t *state) {
  ERR_clear_error();
  int r = SSL_connect(state->ssl);
  if (r == 1) {
    tls_verdict_t v;
    tls_verdict(state, g_dial.have_cas, &v);
    tls_report(state, g_dial.entry, v.ok ? "tlsok" : v.noca ? "tlsnoca" : "tlsbad", v.reason,
               v.names);
    if (g_dial.tlsm.mode == POOL_TLS_VERIFY && !v.ok) {
      /* verify: refused before NICK/USER; the name's next address, then the
       * next server */
      log_message(L_INFO, state,
                  "[WARN] TLS certificate of %s:%s NOT accepted (%s%s%s%s): tls is verify, so "
                  "nothing was sent\n",
                  g_dial.host, g_dial.ports[0] ? g_dial.ports[0] : "", v.reason,
                  v.names[0] ? "; names: " : "", v.names, "");
      dial_tls_refused(state, v.reason);
      return;
    }
    log_message(L_INFO, state, "[INFO] Secure TLS connection established.\n");
    state->irc_tls_verified = v.ok;
    usnprintf(state->irc_tls_why, sizeof(state->irc_tls_why), "%s", v.reason);
    if (v.ok)
      log_message(L_INFO, state, "[INFO] TLS certificate of %s verified.\n", g_dial.host);
    else
      log_message(L_INFO, state,
                  "[WARN] TLS certificate of %s NOT verified (%s%s%s): the link is encrypted, "
                  "but the server's identity is unchecked%s\n",
                  g_dial.host, v.reason, v.names[0] ? "; names: " : "", v.names,
                  g_dial.tlsm.checking ? " (no tls setting yet: checking)" : "");
    dial_up(state, true);
    return;
  }
  int err = SSL_get_error(state->ssl, r);
  if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
    g_dial.want_read = err == SSL_ERROR_WANT_READ;
    return;
  }
  unsigned long ec = ERR_peek_last_error();
  char why[POOL_TLS_REASON_MAX + 1];
  usnprintf(why, sizeof(why), "TLS handshake failed%s%s", ec ? ": " : "",
            ec && ERR_reason_error_string(ec) ? ERR_reason_error_string(ec) : "");
  log_message(L_INFO, state, "[WARN] %s:%s: %s\n", g_dial.host,
              g_dial.ports[0] ? g_dial.ports[0] : "", why);
  tls_report(state, g_dial.entry, "tlserr", why, "");
  dial_tls_refused(state, why);
}

/* Up: back to a blocking socket (the reads and writes are as before) and
 * the registration goes out. */
static void dial_up(bot_state_t *state, bool tls) {
  state->nick_generation_attempt = 0; /* a new link starts the alternates over */
  int sockfd = g_dial.fd;
  fcntl(sockfd, F_SETFL, g_dial.flags);
  /* Blocking again, but bounded: a peer that stalls mid-record or stops
   * reading must not freeze the whole loop.  A timed-out read surfaces as
   * EAGAIN / SSL_ERROR_WANT_READ (kept, the loop comes back); a timed-out
   * write is an error and drops the link. */
  struct timeval io_tv = {IRC_IO_TIMEOUT, 0};
  (void)setsockopt(sockfd, SOL_SOCKET, SO_RCVTIMEO, &io_tv, sizeof(io_tv));
  (void)setsockopt(sockfd, SOL_SOCKET, SO_SNDTIMEO, &io_tv, sizeof(io_tv));
  g_dial.fd = -1;
  g_dial.tls = false;
  if (g_dial.res) freeaddrinfo(g_dial.res);
  g_dial.res = g_dial.ai = NULL;
  state->is_ssl = tls;
  if (!tls) {
    state->irc_tls_verified = false;
    state->irc_tls_why[0] = '\0';
    log_message(L_INFO, state, "[INFO] Insecure connection established.\n");
  }
  plain_first = !tls; /* the first bytes of a plain link may be a TLS alert */

  state->server_fd = sockfd;
  sendq_clear(state); /* new link: empty queue, full burst */
  isupport_reset(state);
  state->status = S_CONNECTED;
  state->last_pong_time = time(NULL);
  state->pong_pending = false;
  state->connection_time = time(NULL);
  usnprintf(state->current_nick, sizeof(state->current_nick), "%s",
           state->target_nick);
  irc_printf(state, "NICK %s\r\n", state->current_nick);
  irc_printf(state, "USER %s 0 * :%s\r\n", state->user, state->gecos);
}

void irc_dial_fill_fds(bot_state_t *state, fd_set *rfds, fd_set *wfds, int *max_fd) {
  (void)state;
  if (g_dial.fd < 0) return;
  FD_SET(g_dial.fd, g_dial.tls && g_dial.want_read ? rfds : wfds);
  if (g_dial.fd > *max_fd) *max_fd = g_dial.fd;
}

void irc_dial_process(bot_state_t *state, const fd_set *rfds, const fd_set *wfds) {
  if (g_dial.fd < 0 || !(fd_isset(g_dial.fd, rfds) || fd_isset(g_dial.fd, wfds))) return;
  if (g_dial.tls) {
    dial_tls_step(state);
    return;
  }
  int err = 0;
  socklen_t el = sizeof(err);
  if (getsockopt(g_dial.fd, SOL_SOCKET, SO_ERROR, &err, &el) != 0) err = errno;
  if (err == 0) {
    dial_connected(state);
  } else {
    dial_drop(state);
    dial_next(state);
  }
}

/* A step that has not finished in its bound: on to the next address. */
void irc_dial_tick(bot_state_t *state) {
  dial_resolve_poll(state);
  int bound = g_dial.tls ? IRC_TLS_TIMEOUT : IRC_DIAL_TIMEOUT;
  if (g_dial.fd < 0 || time(NULL) - g_dial.started <= bound) return;
  log_message(L_INFO, state, g_dial.tls ? "[INFO] TLS handshake timeout after %d seconds.\n"
                                        : "[INFO] Connection timeout after %d seconds.\n",
              bound);
  if (g_dial.tls) {
    /* a handshake that stalls is a failed one: counted, the next address */
    tls_report(state, g_dial.entry, "tlserr", "TLS handshake timed out", "");
    dial_tls_refused(state, "TLS handshake timed out");
    return;
  }
  dial_drop(state);
  dial_next(state);
}

bool irc_dialing(const bot_state_t *state) {
  (void)state;
  return g_dial.fd >= 0 || g_dial.rid != 0;
}

/* Give the dial up entirely (a disconnect, a server change, shutdown). */
void irc_dial_abort(bot_state_t *state) {
  dial_drop(state);
  bot_resolve_cancel(g_dial.rid); /* a late answer is dropped by its thread */
  g_dial.rid = 0;
  if (g_dial.res) freeaddrinfo(g_dial.res);
  g_dial.res = g_dial.ai = NULL;
}

/* The IRC dial's start, moved with the rest by bot_clock_rebase. */
void irc_client_clock_shift(long long d, time_t now) {
  if (g_dial.started <= 0) return;
  g_dial.started = g_dial.started + (time_t)d < 1 ? 1 : g_dial.started + (time_t)d;
  if (g_dial.started > now) g_dial.started = now;
}

/* A plain link answered with a TLS alert: the port expects TLS.  Logged,
 * reported to the hub, the server left for an hour and the next one dialed;
 * the bot never switches to TLS by itself (the admin sets tls=). */
static void plain_tls_alert(bot_state_t *state) {
  int idx = state->irc_server_idx;
  const char *name = idx >= 0 && idx < state->server_count ? state->server_list[idx] : "server";
  /* a hub-managed bot cannot set it itself: the hub keeps the record it holds */
  log_message(L_INFO, state,
              "[WARN] %s answered a plain connect with a TLS alert: this port expects TLS but "
              "tls is off; leaving it (%s %s %s)\n", name,
              state->hub_count > 0 ? "set tls=verify or tls=noverify on the hub: server set"
                                   : "set tls=verify or tls=noverify with: +server",
              name, state->hub_count > 0 ? "tls=verify" : "verify");
  const pool_entry_t *e = pool_entry_of_slot(state, idx);
  if (e) tls_report(state, e->s.uuid, "tlsneeds", "plain connect answered with a TLS alert", "");
  /* a setting corrected while the plain connect was in flight (the pool changed
   * after the dial began): the hold belongs to the old one, so none is set --
   * the next dial uses the new setting at once */
  bool same_setting = dial_setting_unchanged(state, idx);
  if (idx >= 0 && idx < state->server_count && same_setting) {
    server_block_t *b = &state->server_blocks[idx];
    b->kind = SB_NEEDS_TLS;
    b->tls_sig = pool_tls_sig(&g_dial.tlsm);
    b->strikes = 1;
    b->until = time(NULL) + NEEDS_TLS_HOLD;
    usnprintf(b->reason, sizeof(b->reason), "expects TLS");
  }
  irc_disconnect(state);
}

/* A plain link closed before the server sent a byte: only a hint. */
static void plain_closed_first(bot_state_t *state) {
  int idx = state->irc_server_idx;
  log_message(L_INFO, state,
              "[INFO] %s closed the plain connection without a word: it may be a TLS port\n",
              idx >= 0 && idx < state->server_count ? state->server_list[idx] : "server");
}

void irc_handle_read(bot_state_t *state) {
  if (buffer_len >= (int)(sizeof(read_buffer) - 1)) {
      log_message(L_INFO, state, "[WARN] Receive buffer full (line too long). Flushing buffer.\n");
      /* keep a trailing CR: the CRLF may straddle this read */
      buffer_len = (read_buffer[sizeof(read_buffer) - 2] == '\r') ? 1 : 0;
      read_buffer[0] = '\r';
      discarding_line = true;
  }

  ssize_t bytes_read;
  if (state->is_ssl) {
    ERR_clear_error(); /* SSL_get_error reads the thread's queue (IC-8) */
    bytes_read = SSL_read(state->ssl, read_buffer + buffer_len,
                          (int)(sizeof(read_buffer) - (size_t)buffer_len - 1));
    if (bytes_read <= 0) {
      int saved_errno = errno;
      int ssl_err = SSL_get_error(state->ssl, (int)bytes_read);
      /* SO_RCVTIMEO expiry: WANT_READ, or SYSCALL with EAGAIN on older libs */
      if (ssl_err == SSL_ERROR_SYSCALL && bytes_read < 0 &&
          IO_WOULD_BLOCK(saved_errno)) {
        ERR_clear_error();
        return;
      }
      if (ssl_err != SSL_ERROR_WANT_READ && ssl_err != SSL_ERROR_WANT_WRITE) {
        if (ssl_err != SSL_ERROR_ZERO_RETURN) ERR_print_errors_fp(stderr);
        irc_disconnect(state);
      }
      return;
    }
  } else {
    bytes_read = read(state->server_fd, read_buffer + buffer_len,
                      sizeof(read_buffer) - (size_t)buffer_len - 1);
    if (bytes_read <= 0) {
      if (bytes_read == 0 || (!IO_WOULD_BLOCK(errno) && errno != EINTR)) {
        bool first = plain_first;
        plain_first = false;
        if (first && bytes_read == 0 && !state->irc_attempt_ok)
          plain_closed_first(state);
        irc_disconnect(state);
      }
      return;
    }
    if (plain_first) {
      plain_first = false;
      /* a TLS alert record (0x15 0x03 ...) as the first bytes of a plain
       * connect is the server saying it speaks TLS here */
      if (bytes_read >= 2 && (unsigned char)read_buffer[buffer_len] == 0x15 &&
          (unsigned char)read_buffer[buffer_len + 1] == 0x03) {
        plain_tls_alert(state);
        return;
      }
    }
  }

  buffer_len += (int)bytes_read;
  read_buffer[buffer_len] = '\0';

  if (discarding_line) {
    char *crlf = find_crlf(read_buffer, (size_t)buffer_len);
    if (!crlf) {
      /* still inside the overlong line: drop it, keep only a trailing CR */
      buffer_len = (read_buffer[buffer_len - 1] == '\r') ? 1 : 0;
      read_buffer[0] = '\r';
      read_buffer[buffer_len] = '\0';
      return;
    }
    int cut = (int)(crlf - read_buffer) + 2;
    memmove(read_buffer, read_buffer + cut, (size_t)(buffer_len - cut));
    buffer_len -= cut;
    read_buffer[buffer_len] = '\0';
    discarding_line = false;
  }

  char *line_start = read_buffer;
  char *line_end;

  /* find_crlf over the bytes read, not strstr: a NUL from the server must not
   * hide every later CRLF (review IC-3).  A line holding a NUL is parsed up to it. */
  while (line_start < read_buffer + buffer_len &&
         (line_end = find_crlf(line_start,
                               (size_t)(read_buffer + buffer_len - line_start))) != NULL) {
    *line_end = '\0';
    /* liveness: a complete line, not bare bytes (review RIC-B2) */
    state->last_pong_time = time(NULL);
    if (!HIDEPINGPONG || !irc_line_is_keepalive(line_start))
      log_raw(state, "[RAW_RECV] ", line_start);
    unsigned gen = link_gen;
    parser_handle_line(state, line_start);
    if (gen != link_gen) {
      /* A handler tore the link down (wrong-network hold, jump): the rest
       * of this batch belongs to the old link. irc_disconnect reset the
       * buffer already. */
      buffer_len = 0;
      read_buffer[0] = '\0';
      return;
    }
    line_start = line_end + 2;
  }

  int remaining = buffer_len - (int)(line_start - read_buffer);
  if (remaining < 0) remaining = 0;
  if (remaining > 0 && line_start != read_buffer) {
      memmove(read_buffer, line_start, (size_t)remaining);
  }
  buffer_len = remaining;
  read_buffer[buffer_len] = '\0';
}

/* 2026-12-23 #7: the handshake limits count from the TCP link coming up, not
 * from the dial's start (a slow name lookup used up the whole budget).  The
 * connect phase (hub_fd set, not yet connected) is bounded by HUB_DIAL_TIMEOUT
 * in hub_client_connect. */
static time_t hub_link_ref(const bot_state_t *state) {
  return state->hub_link_up_at ? state->hub_link_up_at : state->last_hub_connect_attempt;
}

void irc_check_status(bot_state_t *state) {
  time_t now = time(NULL);

  // --- HUB WATCHDOG ---
  // Only monitor the hub connection if we aren't in standalone mode
  if (state->hub_count > 0 && state->hub_fd != -1 && state->hub_authenticated) {
    // If we haven't received a PONG or any encrypted data for 120 seconds,
    // the hub connection has likely "zombied" or the network path is dead.
    if (now - state->last_hub_activity > 120) {
      log_message(L_INFO, state, "[HUB] Connection timed out (Watchdog). Reconnecting...\n");
      /* the full teardown (session key wiped, auth state reset), keeping the
       * retry timing the watchdog always had */
      time_t last_attempt = state->last_hub_connect_attempt;
      hub_client_disconnect(state);
      state->last_hub_connect_attempt = last_attempt;
      // Note: the main loop's hub_client_connect() will handle the retry logic
    }
  } else if (state->hub_count > 0 && state->hub_connected && !state->hub_authenticated &&
             hub_client_awaiting_challenge() &&
             now - hub_link_ref(state) > HUB_DIAL_TIMEOUT &&
             !hub_client_data_waiting(state)) {
    log_message(L_INFO, state, "[HUB] No challenge from the hub in %d s — dropping the link\n",
                HUB_DIAL_TIMEOUT);
    hub_client_disconnect(state);
  } else if (state->hub_count > 0 && state->hub_fd != -1 && state->hub_connected &&
             !state->hub_authenticated && now - hub_link_ref(state) > HUB_AUTH_TIMEOUT &&
             !hub_client_data_waiting(state)) {
    log_message(L_INFO, state, "[HUB] Handshake not finished in %d s — dropping the link\n",
                HUB_AUTH_TIMEOUT);
    hub_client_disconnect(state);
  }

  // --- IRC SERVER STATUS ---
  if (!(state->status & S_CONNECTED)) {
    /* Floor between attempts.  Without it a server that drops us before
     * registration is redialled every main-loop tick (~1 s) -- the pattern
     * that gets a host throttled and then Z-lined.  Per-server ban/throttle
     * holds are applied inside irc_connect(). */
    irc_dial_tick(state);
    if (!irc_dialing(state) && now - state->last_irc_attempt >= IRC_RECONNECT_MIN_INTERVAL)
      irc_connect(state);
    return;
  }

  /* Registration watchdog.  A complete received line refreshes last_pong_time, and
   * a server answers an unregistered client's PING (451 or PONG), so without
   * this a link that never reaches 001 is held open forever, off IRC. */
  if (!(state->status & S_AUTHED) &&
      now - state->connection_time > IRC_REGISTER_TIMEOUT) {
    log_message(L_INFO, state,
                "[INFO] No registration (001) after %d seconds. "
                "Disconnecting.\n", IRC_REGISTER_TIMEOUT);
    irc_disconnect(state);
    return;
  }

  if (now - state->last_pong_time > DEAD_SERVER_TIMEOUT) {
    log_message(L_INFO, state, "[INFO] Server timed out. Disconnecting.\n");
    irc_disconnect(state);
    return;
  }

  if (!state->pong_pending &&
      (now - state->last_pong_time > CHECK_LAG_TIMEOUT)) {
    irc_printf(state, "PING :%lld\r\n", (long long)now);
    state->pong_pending = true;
  }

  // --- NICK & CHANNEL MANAGEMENT ---
  if ((state->status & S_AUTHED) && state->overlong_since &&
      now - state->overlong_since > NICK_OVERLONG_TIMEOUT) {
    log_message(L_INFO, state,
                "[INFO] Still under %s (over %d characters) after %ds: reconnecting\n",
                state->overlong_nick, MAX_NICK - 1, NICK_OVERLONG_TIMEOUT);
    irc_disconnect(state);
    return;
  }
  if (state->status & S_AUTHED) {
    netcheck_tick(state);
    if (!(state->status & S_CONNECTED)) return; /* the check dropped this link */
    /* channel_manager_check_joins() runs once per tick from the main loop,
     * right after this function (review 2026-12-13 MN-4). */

    if (irc_casecmp(state->current_nick, state->target_nick) != 0 &&
        irc_casecmp(state->nick_refused, state->target_nick) != 0) {
      if (now - state->nick_release_time > NICK_TAKE_TIME) {
        if (now - state->last_nick_attempt > NICK_RETRY_TIME) {
          log_message(L_INFO, state,
                      "[INFO] Attempting to reclaim primary nick '%s'.\n",
                      state->target_nick);
          irc_attempt_nick_change(state, state->target_nick);
        }
      } else {
        /* once per hold, not once per loop tick (review 2026-12-13 IC-7) */
        static time_t hold_logged_for = 0;
        if (hold_logged_for != state->nick_release_time) {
          hold_logged_for = state->nick_release_time;
          log_message(L_INFO, state,
                      "[INFO] Nick reclaim on hold for %d seconds.\n",
                      (int)NICK_TAKE_TIME);
        }
      }
    }
  }
}

void irc_attempt_nick_change(bot_state_t *state, const char *new_nick) {
  log_message(L_DEBUG, state, "[DEBUG] Attemping NICK to %s\n", new_nick);
  irc_printf(state, "NICK %s\r\n", new_nick);
  state->last_nick_attempt = time(NULL);
}

/* Review 10b: the server put us under `nick`, over the 9 bytes a bot nick may
 * be (a long 001, a services rename to Guest123456).  Nothing longer is
 * stored or sent to the hub: the bot renames itself back to its target now,
 * and with current_nick empty the reclaim in irc_check_status keeps trying;
 * a refused target falls back to the 9-byte alternates (the 433 handler).
 * Still over 9 after NICK_OVERLONG_TIMEOUT, it reconnects. */
void irc_nick_overlong(bot_state_t *state, const char *nick) {
  if (!state->overlong_since) state->overlong_since = time(NULL);
  usnprintf(state->overlong_nick, sizeof(state->overlong_nick), "%s", nick);
  state->current_nick[0] = '\0';
  log_message(L_INFO, state,
              "[INFO] Server put me under %s, over %d characters: renaming back to %s\n",
              state->overlong_nick, MAX_NICK - 1, state->target_nick);
  irc_attempt_nick_change(state, state->target_nick);
}

void irc_generate_new_nick(bot_state_t *state) {
  const char nick_append_chars[] = "_`^";
  const int num_special_chars = sizeof(nick_append_chars) - 1;
  char new_nick[MAX_NICK];
  int attempt = state->nick_generation_attempt;

  /* Alternates are the target cut to 8 characters plus one suffix.  A target
   * no ircd accepts (a nick loaded from an old config) would make every
   * alternate fail the same way, so only its RFC 2812 characters are kept,
   * and "bot" stands in if none can lead. */
  char base_nick[9];
  size_t base_len = 0;
  for (const char *p = state->target_nick;
       *p && base_len < sizeof(base_nick) - 1; p++) {
    char one[2] = {*p, '\0'};
    char probe[3] = {'a', *p, '\0'};
    if (base_len == 0 ? is_rfc_nick(one) : is_rfc_nick(probe))
      base_nick[base_len++] = *p;
  }
  base_nick[base_len] = '\0';
  if (base_len == 0)
    usnprintf(base_nick, sizeof(base_nick), "bot");

  /* Every alternate refused: wrap around and send the first again, so
   * registration is never left silent until the timeout (review 2026-12-13
   * IC-9).  dial_up() starts each link from 0. */
  if (attempt >= num_special_chars + 10) attempt = 0;
  if (attempt < num_special_chars)
    usnprintf(new_nick, MAX_NICK, "%s%c", base_nick, nick_append_chars[attempt]);
  else
    usnprintf(new_nick, MAX_NICK, "%s%d", base_nick, attempt - num_special_chars);
  usnprintf(state->current_nick, sizeof(state->current_nick), "%s", new_nick);
  state->nick_generation_attempt = attempt + 1;
  irc_attempt_nick_change(state, new_nick);
}

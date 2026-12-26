#include <ctype.h>
#include <math.h>
#include <openssl/bio.h>
#include <openssl/buffer.h>
#include <openssl/rand.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include <unistd.h>

#include "bot.h"
#include "utf8_cut.h"

/* Render an elapsed span as "0d 16h 31m 55s" for the status readout. */
static void status_fmt_elapsed(char *buf, size_t len, time_t since) {
  long d = (long)(time(NULL) - since);
  if (since <= 0 || d < 0) d = 0;
  usnprintf(buf, len, "%ldd %ldh %ldm %lds", d / 86400, (d % 86400) / 3600,
           (d % 3600) / 60, d % 60);
}

/* Compact duration for the bot tree: "3d4h", "16h31m", "45s".  Two units is
 * enough to judge an uptime at a glance and keeps the column narrow. */
static void tree_fmt_uptime(char *buf, size_t len, time_t secs) {
  if (secs <= 0) { usnprintf(buf, len, "-"); return; }
  long d = (long)secs / 86400, h = ((long)secs % 86400) / 3600;
  long m = ((long)secs % 3600) / 60, s = (long)secs % 60;
  if (d)      usnprintf(buf, len, "%ldd%ldh", d, h);
  else if (h) usnprintf(buf, len, "%ldh%ldm", h, m);
  else if (m) usnprintf(buf, len, "%ldm%lds", m, s);
  else        usnprintf(buf, len, "%lds", s);
}

/* Display columns of a UTF-8 string: continuation bytes do not advance the
 * cursor, so the box-drawing glyphs below line up with plain ASCII names.
 * No attempt at double-width CJK -- names here are nicks and hub labels. */
static size_t tree_width(const char *s) {
  size_t w = 0;
  for (; s && *s; s++)
    if ((*s & 0xC0) != 0x80) w++;
  return w;
}

/* A node is the last child at its level when no later row shares its depth
 * before a shallower one appears.  The 'd' (disconnected) rows are a flat
 * tail, not part of the tree, so they stop the scan. */
static bool tree_is_last(const bot_state_t *state, int i) {
  int d = state->bot_tree[i].depth;
  for (int j = i + 1; j < state->bot_tree_count; j++) {
    if (state->bot_tree[j].kind == 'd') break;
    if (state->bot_tree[j].depth < d) return true;
    if (state->bot_tree[j].depth == d) return false;
  }
  return true;
}

static bool tree_has_children(const bot_state_t *state, int i) {
  int j = i + 1;
  if (j >= state->bot_tree_count || state->bot_tree[j].kind == 'd')
    return false;
  return state->bot_tree[j].depth > state->bot_tree[i].depth;
}

/* Box-drawing prefix for one row.  last_at[] carries, for each open level,
 * whether the ancestor there was the last of its siblings -- that is what
 * decides between a continuing "|" and blank space in the gutter. */
static void tree_prefix(char *out, size_t cap, int depth, const bool *last_at,
                        bool is_last, bool has_kids) {
  size_t o = 0;
  out[0] = '\0';
  if (depth == 0) return; /* the root carries no connector */
  for (int a = 1; a < depth; a++) {
    const char *seg = last_at[a] ? "  " : "\xe2\x94\x82 "; /* space or │ */
    size_t sl = strlen(seg);
    if (o + sl >= cap) return;
    memcpy(out + o, seg, sl);
    o += sl;
  }
  const char *corner = is_last ? "\xe2\x94\x94" : "\xe2\x94\x9c"; /* └ or ├ */
  const char *joint = has_kids ? "\xe2\x94\xac" : "\xe2\x94\x80"; /* ┬ or ─ */
  int n = usnprintf(out + o, cap - o, "%s\xe2\x94\x80%s ", corner, joint);
  if (n < 0 || (size_t)n >= cap - o) out[o] = '\0';
}

/* Rows a list reply may print before it stops.  On IRC every row goes through
 * the paced send queue, so lists stop at BOT_STATUS_MAX_LINES (anti-flood); a DCC chat has no such limit, so it gets everything. */
static int reply_row_cap(const bot_state_t *state) {
  return state->dcc_reply ? INT_MAX : BOT_STATUS_MAX_LINES;
}

/* The line a capped list ends with, so a cut list never passes for a whole
 * one.  Silent: nothing was left out. */
static void reply_rows_omitted(bot_state_t *state, const char *nick,
                               int omitted, const char *what) {
  if (omitted <= 0)
    return;
  irc_printf(state,
             "PRIVMSG %s :| (+%d more %s not shown -- ask over 'dcc' for the "
             "full list)\r\n",
             nick, omitted, what);
}

/* The 'bots' table: the name cell (tree connector + label), then version,
 * uptime and IRC server, in the order the header names them.  A column never
 * narrows below the width the header was drawn for; a wider value widens it
 * for every row.  Names past BOTS_NAME_COL_MAX keep the minimum gap instead of
 * pushing the whole table right. */
#define BOTS_NAME_COL_MIN    19
#define BOTS_NAME_COL_MAX    48
#define BOTS_VERSION_COL_MIN 12
#define BOTS_UPTIME_COL_MIN  13
#define BOTS_COL_GAP         2

typedef struct {
  char name[4 * MAX_TREE_DEPTH + 16 + TREE_NAME_MAX + 32]; /* prefix + label */
  char version[TREE_VERSION_MAX + TREE_VARIANT_MAX + 4]; /* "2.4.0 (rs)" */
  char uptime[32];
  char server[TREE_SERVER_MAX + 1];
} bots_row_t;

/* The version cell: the version with the code base after it, "2.4.0 (rs)".
 * A node whose hub did not report a code base shows the bare version. */
static void bots_fmt_version(char *out, size_t cap, const char *version,
                             const char *variant) {
  const char *v = (version && version[0]) ? version : "-";
  if (variant && variant[0])
    usnprintf(out, cap, "%s (%s)", v, variant);
  else
    usnprintf(out, cap, "%s", v);
}

/* Row i of the hub-pushed tree.  last_at[] carries the ancestors' last-child
 * flags from row to row, exactly as tree_prefix() needs them. */
static void bots_tree_row(const bot_state_t *state, int i, bool *last_at,
                          size_t last_cap, bots_row_t *c) {
  const bot_tree_row_t *r = &state->bot_tree[i];
  bool is_last = tree_is_last(state, i);
  if (r->depth >= 0 && (size_t)r->depth < last_cap)
    last_at[r->depth] = is_last;

  char prefix[4 * MAX_TREE_DEPTH + 16]; /* "│ " is 4 bytes a level */
  tree_prefix(prefix, sizeof(prefix), r->depth, last_at, is_last,
              tree_has_children(state, i));

  /* A hub node is labelled so it cannot be mistaken for a bot, and an
   * unlinked peer says so rather than looking like a healthy branch. */
  char label[TREE_NAME_MAX + 32];
  if (r->kind == 'h')
    usnprintf(label, sizeof(label), "%s%s", r->name[0] ? r->name : "(hub)",
             r->online ? "" : " (unlinked)");
  else {
    usnprintf(label, sizeof(label), "%s", r->name[0] ? r->name : "(unnamed)");
    field_unescape_inplace(label); /* a bot's nick travels escaped (plan H3) */
  }
  usnprintf(c->name, sizeof(c->name), "%s%s", prefix, label);

  /* Hubs carry a version too (HUB_VERSION, gossiped in the roster header);
   * an older hub that does not send one shows "-".  Hubs have no IRC server
   * at all, so that column says so explicitly. */
  bots_fmt_version(c->version, sizeof(c->version), r->version, r->variant);
  /* A hub that sends the node's start time leaves the uptime to us (a clock
   * skew past it is "-", not a negative).  An older hub stamped the uptime
   * when it pushed, so a live node has been up that much longer by now.  An
   * unlinked hub has no uptime at all. */
  time_t now = time(NULL), age = now - state->bot_tree_ts, up;
  if (r->kind == 'h' && !r->online)
    up = 0;
  else if (r->has_started)
    up = r->started > 0 ? now - r->started : 0;
  else
    up = r->uptime > LLONG_MAX - (age > 0 ? age : 0) ? LLONG_MAX
                                                      : r->uptime + (age > 0 ? age : 0);
  tree_fmt_uptime(c->uptime, sizeof(c->uptime), up);
  usnprintf(c->server, sizeof(c->server), "%s",
           r->kind == 'h' ? "(hub)" : (r->server[0] ? r->server : "-"));
}

/* Ad-hoc (no hub tree): this bot at the root.  Only our own row can carry a
 * version, uptime or server; nothing reports the trusted bots' to us. */
static void bots_self_row(const bot_state_t *state, bots_row_t *c) {
  usnprintf(c->name, sizeof(c->name), "%s",
           state->current_nick[0] ? state->current_nick : "me");
  bots_fmt_version(c->version, sizeof(c->version), BOT_VERSION,
                   BOT_UPDATE_VARIANT);
  tree_fmt_uptime(c->uptime, sizeof(c->uptime),
                  time(NULL) - state->bot_start_time);
  usnprintf(c->server, sizeof(c->server), "%.*s", (int)sizeof(c->server) - 1,
           (state->status & S_CONNECTED) && state->actual_server_name[0]
               ? state->actual_server_name : "-");
}

static void bots_trusted_row(const bot_state_t *state, int i, bots_row_t *c) {
  char bnick[MAX_NICK];
  auth_trusted_bot_nick(&state->trusted_bots[i], bnick);
  char prefix[4 * MAX_TREE_DEPTH + 16]; /* "│ " is 4 bytes a level */
  tree_prefix(prefix, sizeof(prefix), 1, NULL,
              i == state->trusted_bot_count - 1, false);
  usnprintf(c->name, sizeof(c->name), "%s%s", prefix,
           bnick[0] ? bnick : "(unnamed)");
  usnprintf(c->version, sizeof(c->version), "-");
  usnprintf(c->uptime, sizeof(c->uptime), "-");
  usnprintf(c->server, sizeof(c->server), "-");
}

static void bots_widen(const bots_row_t *c, size_t *name_col, size_t *ver_col,
                       size_t *up_col) {
  size_t w = tree_width(c->name) + BOTS_COL_GAP;
  if (w > BOTS_NAME_COL_MAX) w = BOTS_NAME_COL_MAX;
  if (w > *name_col) *name_col = w;
  w = tree_width(c->version) + BOTS_COL_GAP;
  if (w > *ver_col) *ver_col = w;
  w = tree_width(c->uptime) + BOTS_COL_GAP;
  if (w > *up_col) *up_col = w;
}

/* Spaces that take a cell of display width w out to col, never fewer than
 * BOTS_COL_GAP so adjacent cells cannot run together. */
static void bots_pad(char *out, size_t cap, size_t col, size_t w) {
  size_t n = (w + BOTS_COL_GAP <= col) ? col - w : BOTS_COL_GAP;
  if (n >= cap) n = cap - 1;
  memset(out, ' ', n);
  out[n] = '\0';
}

static void bots_emit(bot_state_t *state, const char *nick,
                      const bots_row_t *c, size_t name_col, size_t ver_col,
                      size_t up_col) {
  char p1[BOTS_NAME_COL_MAX + 1];
  char p2[sizeof(c->version) + BOTS_COL_GAP + 1];
  char p3[sizeof(c->uptime) + BOTS_COL_GAP + 1];
  bots_pad(p1, sizeof(p1), name_col, tree_width(c->name));
  bots_pad(p2, sizeof(p2), ver_col, tree_width(c->version));
  bots_pad(p3, sizeof(p3), up_col, tree_width(c->uptime));
  irc_printf(state, "PRIVMSG %s :| %s%s%s%s%s%s%s\r\n", nick, c->name, p1,
             c->version, p2, c->uptime, p3, c->server);
}

/* CMD-log redaction.  `secret` flags argument positions that carry a secret;
 * those are logged as REDACT_MASK, never as typed.  Since the passwordless
 * change no command takes one (public keys are not secret; channel keys have
 * always been logged as typed), but the table stays an allowlist: a verb
 * missing from it is logged without its name or arguments, because a typo can
 * put anything in any position.  A new command belongs here, with any secret
 * arguments flagged. */
#define REDACT_ARG1 1u
#define REDACT_ARG2 2u
#define REDACT_ARG3 4u
#define REDACT_MASK "********"

typedef struct {
  const char *name;
  unsigned secret;
} cmd_log_rule_t;

static const cmd_log_rule_t LOGGABLE_CMDS[] = {
  {"+admin", 0},   {"+oper", 0},    {"chkey", 0},
  {"die", 0},      {"jump", 0},     {"join", 0},      {"part", 0},
  {"op", 0},       {"invite", 0},   {"+bot", 0},      {"-bot", 0},
  {"status", 0},   {"givenick", 0}, {"chnick", 0},
  {"setlog", 0},   {"getlog", 0},   {"admins", 0},    {"opers", 0},
  {"match", 0},    {"-admin", 0},   {"-oper", 0},     {"+usermask", 0},
  {"-usermask", 0}, {"+server", 0}, {"-server", 0},   {"update", 0},
  {"+hub", 0},     {"-hub", 0},     {"rekey", 0},     {"help", 0},
  {"dcc", 0},      {"servers", 0},  {"bots", 0},
  {"chanmode", 0}, {"chanset", 0},  {"+ban", 0},      {"-ban", 0},
  {"bans", 0},     {"chattr", 0},   {"chanoper", 0},  {"unban", 0},
  {"key", 0},
  {NULL, 0}
};

/* ---- Passwordless admin/oper transport (irchub/docs/passwordless.md §4) ----
 *
 *   ~A2A <sig_b64> <ts>:<nonce>     auth request, Ed25519-signed
 *   ~A2K <b64(eph|iv|ct|tag)>       NOTICE reply: this bot's pubkey, sealed
 *                                   to the user's X25519 key
 *   ~A2S <b64(eph|iv|ct|tag)>       command, sealed to this bot's X25519 key
 *                                   with the user's static key mixed in; its
 *                                   replies come back sealed (§4.7).  The
 *                                   plain-reply ~A2 frame is refused since
 *                                   2.5.7 (review CM-8): no reply, no key
 *                                   ever leaves the bot in clear text
 *   ~A2R <b64(iv|ct|tag)>           a reply to a ~A2S command: "<seq>:<more>:
 *                                   <text>" under a key derived from that
 *                                   command's exchange (crypto_open_rk)
 *
 * Every context string is  LABEL "\0" lc(botnick) "\0" lc(user nick) ...:
 * the bot nick is `dest` (our current nick) and the user nick the PRIVMSG
 * source, so a frame is only valid for one bot and one sender nick.  On a DCC
 * chat both are the nicks from when the chat was offered (dcc_session_t). */

/* ASCII-lowercase copy; false if in does not fit. */
static bool lc_copy(char *out, size_t cap, const char *in) {
  size_t n = strlen(in);
  if (n == 0 || n >= cap) return false;
  for (size_t i = 0; i <= n; i++) {
    unsigned char c = (unsigned char)in[i];
    out[i] = (c >= 'A' && c <= 'Z') ? (char)(c + 32) : (char)c;
  }
  return true;
}

/* label "\0" lc(botnick) "\0" lc(usernick) [ "\0" extra ] -> buf; 0 on error */
static size_t a2_context(unsigned char *buf, size_t cap, const char *label,
                         const char *botnick, const char *usernick,
                         const char *extra) {
  char b[A2_NICK_MAX], u[A2_NICK_MAX];
  if (!lc_copy(b, sizeof(b), botnick) || !lc_copy(u, sizeof(u), usernick))
    return 0;
  int n = extra
      ? usnprintf((char *)buf, cap, "%s%c%s%c%s%c%s", label, 0, b, 0, u, 0, extra)
      : usnprintf((char *)buf, cap, "%s%c%s%c%s", label, 0, b, 0, u);
  return (n > 0 && (size_t)n < cap) ? (size_t)n : 0;
}

static bool admin_nonce_seen(const bot_state_t *state, uint64_t nonce,
                             time_t now) {
  for (int i = 0; i < MAX_SEEN_HASHES; i++)
    if (state->admin_nonces[i].nonce == nonce &&
        now - state->admin_nonces[i].ts <= NONCE_TTL_SECONDS)
      return true;
  return false;
}

static void admin_nonce_record(bot_state_t *state, uint64_t nonce, time_t now) {
  state->admin_nonces[state->admin_nonce_idx] = (nonce_entry_t){nonce, now};
  state->admin_nonce_idx = (state->admin_nonce_idx + 1) % MAX_SEEN_HASHES;
}

/* ~A2A: verify the signed auth request and answer with the ~A2K lockbox.
 * Silent on the wire for every failure (no oracle for which usermasks
 * exist); each is logged at L_CMD. */
static void a2_handle_auth(bot_state_t *state, const char *nick,
                           const char *user_host, const char *dest,
                           const char *arg) {
  /* arg = "<sig_b64:88> <ts>:<nonce:16 hex>" */
  const char *sp = strchr(arg, ' ');
  if (!sp || sp - arg != 88) {
    log_message(L_CMD, state, "[CMD] ~A2A from %s: malformed\n", user_host);
    return;
  }
  char sig_b64[89];
  memcpy(sig_b64, arg, 88);
  sig_b64[88] = '\0';
  char tsn[40];
  if (strlen(sp + 1) >= sizeof(tsn)) {
    log_message(L_CMD, state, "[CMD] ~A2A from %s: malformed\n", user_host);
    return;
  }
  usnprintf(tsn, sizeof(tsn), "%s", sp + 1);

  /* Validate "<ts>:<nonce>" by reusing the envelope parser on a copy with a
   * dummy command appended. */
  char probe[48];
  usnprintf(probe, sizeof(probe), "%s:x", tsn);
  time_t ts;
  uint64_t nonce;
  char *dummy;
  if (!envelope_parse(probe, &ts, &nonce, &dummy) || strcmp(dummy, "x") != 0) {
    log_message(L_CMD, state, "[CMD] ~A2A from %s: bad ts/nonce\n", user_host);
    return;
  }
  time_t now = time(NULL);
  if (llabs((long long)(now - ts)) > A2_TS_SKEW) {
    log_message(L_CMD, state, "[CMD] ~A2A from %s: timestamp skew %lds\n",
                user_host, (long)(now - ts));
    return;
  }

  int sl = 0;
  unsigned char *sig = base64_decode(sig_b64, &sl);
  unsigned char msg[256];
  size_t ml = a2_context(msg, sizeof(msg), A2A_LABEL, dest, nick, tsn);
  if (!sig || sl != 64 || ml == 0) {
    free(sig);
    log_message(L_CMD, state, "[CMD] ~A2A from %s: malformed\n", user_host);
    return;
  }

  user_record_t *cands[MAX_USER_RECORDS];
  int midx[MAX_USER_RECORDS];
  int nc = auth_user_candidates(state, user_host, cands, midx, MAX_USER_RECORDS);
  user_record_t *who = NULL;
  int who_mask = -1;
  for (int i = 0; i < nc && !who; i++) {
    unsigned char pub[HUB_KEY_RAW_LEN];
    if (crypto_pubkey_b64_decode(cands[i]->pubkey_b64, pub) &&
        crypto_ed25519_verify(pub, msg, ml, sig)) {
      who = cands[i];
      who_mask = midx[i];
    }
  }
  free(sig);
  if (!who) {
    log_message(L_CMD, state, "[CMD] ~A2A from %s: no matching key verified "
                              "(%d candidate%s)\n", user_host, nc,
                nc == 1 ? "" : "s");
    return;
  }
  if (admin_nonce_seen(state, nonce, now)) {
    log_message(L_CMD, state, "[CMD] ~A2A replay from %s\n", user_host);
    return;
  }
  admin_nonce_record(state, nonce, now);
  if (now - who->last_auth_reply < A2_AUTH_REPLY_MIN_INTERVAL ||
      now - state->last_auth_reply_any < A2_AUTH_REPLY_GLOBAL_INTERVAL) {
    log_message(L_CMD, state, "[CMD] ~A2A from %s (%s): throttled\n",
                who->name, user_host);
    return;
  }
  if (!state->self_pub_set) {
    log_message(L_CMD, state, "[CMD] ~A2A: this bot has no identity key\n");
    return;
  }

  /* Lockbox: our public key, sealed anonymously to the user's X25519 key and
   * bound to this request's ts:nonce so the client accepts only the reply
   * to a request it sent. */
  unsigned char upub[HUB_KEY_RAW_LEN], aad[256];
  size_t al = a2_context(aad, sizeof(aad), A2K_LABEL, dest, nick, tsn);
  unsigned char frame[HUB_KEY_RAW_LEN + SEAL_OVERHEAD];
  int fl = -1;
  if (al && crypto_pubkey_b64_decode(who->pubkey_b64, upub))
    fl = crypto_seal(NULL, NULL, upub + 32, A2K_LABEL, aad, al, state->self_pub,
                     HUB_KEY_RAW_LEN, frame, sizeof(frame));
  char *b64 = (fl > 0) ? base64_encode(frame, fl) : NULL;
  if (!b64) {
    log_message(L_CMD, state, "[CMD] ~A2A: sealing the lockbox failed\n");
    return;
  }
  who->last_auth_reply = now;
  state->last_auth_reply_any = now;
  auth_mark_used(state, who, who_mask, now);
  irc_printf(state, "NOTICE %s :~A2K %s\r\n", nick, b64);
  free(b64);
  log_message(L_CMD, state, "[CMD] ~A2A: %s (%s) authenticated; key sent\n",
              who->name, user_host);
}

/* ~A2S: open a sealed command.  Tries the key of every record whose
 * usermask matches the sender; the one whose tag verifies is the sender.
 * only_uuid (a DCC chat's owner, else NULL) limits that to one record.  The
 * reply key is derived into rk (required: CM-8, every reply is sealed).  Returns the record with *cmd pointing into
 * pt, or NULL (logged, silent on the wire).  pt must hold SEAL_MAX_PLAINTEXT
 * + 1 bytes; the caller wipes pt and rk. */
static user_record_t *a2_open_command(bot_state_t *state, const char *nick,
                                      const char *user_host, const char *dest,
                                      const char *only_uuid, const char *b64,
                                      unsigned char *rk, char *pt, char **cmd) {
  const char *tag = "~A2S";
  const char *label = A2S_LABEL;
  if (!rk) return NULL;
  if (strlen(b64) > A2_B64_MAX) {
    log_message(L_CMD, state, "[CMD] %s from %s: oversized\n", tag, user_host);
    return NULL;
  }
  unsigned char aad[160];
  size_t al = a2_context(aad, sizeof(aad), label, dest, nick, NULL);
  int flen = 0;
  unsigned char *frame = base64_decode(b64, &flen);
  if (!frame || flen < SEAL_OVERHEAD || al == 0 || !state->self_pub_set) {
    free(frame);
    log_message(L_CMD, state, "[CMD] %s from %s: malformed\n", tag, user_host);
    return NULL;
  }

  user_record_t *cands[MAX_USER_RECORDS];
  int midx[MAX_USER_RECORDS];
  int nc = auth_user_candidates(state, user_host, cands, midx, MAX_USER_RECORDS);
  user_record_t *who = NULL;
  int who_mask = -1, n = -1;
  unsigned char ed_priv[32], x_priv[32];
  if (nc > 0 && bot_key_decode(state, ed_priv, x_priv)) {
    for (int i = 0; i < nc && !who; i++) {
      unsigned char upub[HUB_KEY_RAW_LEN];
      if (only_uuid && strcmp(cands[i]->uuid, only_uuid) != 0) continue;
      if (!crypto_pubkey_b64_decode(cands[i]->pubkey_b64, upub)) continue;
      n = crypto_open_rk(x_priv, state->self_pub + 32, upub + 32, label, aad,
                         al, frame, (size_t)flen, (unsigned char *)pt,
                         SEAL_MAX_PLAINTEXT, rk ? A2R_LABEL : NULL, rk);
      if (n >= 0) {
        who = cands[i];
        who_mask = midx[i];
      }
    }
  }
  secure_wipe(ed_priv, sizeof(ed_priv));
  secure_wipe(x_priv, sizeof(x_priv));
  free(frame);
  if (!who) {
    log_message(L_CMD, state, "[CMD] %s from %s: did not open for any "
                              "matching key (%d candidate%s)\n", tag, user_host,
                nc, nc == 1 ? "" : "s");
    return NULL;
  }
  pt[n] = '\0';

  /* Reject, don't repair: a CR/LF in an argument would reach irc_printf and
   * split into a second IRC command. */
  time_t ts;
  uint64_t nonce;
  time_t now = time(NULL);
  if (has_control_bytes(pt, (size_t)n)) {
    log_message(L_CMD, state, "[CMD] %s from %s: control character in "
                              "command; dropped\n", tag, user_host);
    return NULL;
  }
  if (!envelope_parse(pt, &ts, &nonce, cmd)) {
    log_message(L_CMD, state, "[CMD] %s from %s: bad envelope\n", tag,
                user_host);
    return NULL;
  }
  if (llabs((long long)(now - ts)) > A2_TS_SKEW) {
    log_message(L_CMD, state, "[CMD] %s from %s: timestamp skew %lds\n", tag,
                user_host, (long)(now - ts));
    return NULL;
  }
  if (admin_nonce_seen(state, nonce, now)) {
    log_message(L_CMD, state, "[CMD] %s replay from %s\n", tag, user_host);
    return NULL;
  }
  admin_nonce_record(state, nonce, now);
  auth_mark_used(state, who, who_mask, now);
  /* No command text here: log_user_command records it. */
  log_message(L_DEBUG, state, "[CMD_DEBUG] %s verified: User='%s' Type=%c\n",
              tag, who->name, who->type);
  return who;
}

/* Append src to dst (current length *len, capacity cap), stopping at the cap.
 * No escaping here: log_message neutralizes control bytes in every line. */
static void cmd_log_append(char *dst, size_t cap, size_t *len,
                           const char *src) {
  for (; *src != '\0' && *len + 1 < cap; src++)
    dst[(*len)++] = *src;
  dst[*len] = '\0';
}

/* Log an authenticated admin/oper command to L_CMD as
 *   [CMD_ADMIN] <account> (<nick!user@host>): <command> <args>
 * with each secret argument replaced by REDACT_MASK.  The dispatcher reads
 * only arg1..arg3 and drops the rest of the line, so nothing past arg3 is
 * logged either. */
static void log_user_command(bot_state_t *state, const char *tag,
                             const user_record_t *who, const char *user_host,
                             const char *command, const char *arg1,
                             const char *arg2, const char *arg3) {
  const cmd_log_rule_t *rule = NULL;
  for (int i = 0; LOGGABLE_CMDS[i].name; i++) {
    if (strcasecmp(command, LOGGABLE_CMDS[i].name) == 0) {
      rule = &LOGGABLE_CMDS[i];
      break;
    }
  }

  char line[MAX_LOG_LINE_LEN];
  size_t len = 0;
  line[0] = '\0';
  cmd_log_append(line, sizeof(line), &len, who ? who->name : "?");
  cmd_log_append(line, sizeof(line), &len, " (");
  cmd_log_append(line, sizeof(line), &len, user_host);
  cmd_log_append(line, sizeof(line), &len,
                 state->dcc_reply ? " via DCC): " : "): ");

  if (!rule) {
    cmd_log_append(line, sizeof(line), &len,
                   "unrecognized command (not logged)");
  } else {
    cmd_log_append(line, sizeof(line), &len, rule->name);
    const char *args[3] = {arg1, arg2, arg3};
    for (int i = 0; i < 3 && args[i]; i++) {
      cmd_log_append(line, sizeof(line), &len, " ");
      cmd_log_append(line, sizeof(line), &len,
                     (rule->secret & (1u << i)) ? REDACT_MASK : args[i]);
    }
  }
  log_message(L_CMD, state, "[%s] %s\n", tag, line);
}

/* `jump`: the host of "host[:port]" or "[v6][:port]" into out; true when a
 * port follows.  A bracketed host keeps its brackets, as the pool and the
 * dial list hold it. */
static bool jump_host_split(const char *in, char *out, size_t cap) {
  usnprintf(out, cap, "%s", in);
  char *colon = out[0] == '[' ? strstr(out, "]:") : strrchr(out, ':');
  if (!colon) return false;
  if (out[0] == '[') colon++;
  *colon = '\0';
  return true;
}

static void dispatch_user_command(bot_state_t *state, const char *nick,
                                  const char *user_host,
                                  user_record_t *auth_user, bool is_admin,
                                  bool is_op, char *command, char *arg1,
                                  char *arg2, char *arg3, char *argline);

/* Split, screen and dispatch one opened command line, from PRIVMSG or a DCC
 * chat.  nick is the reply target; cmd_line points into the caller's
 * plaintext buffer, which the caller wipes. */
static void run_user_command(bot_state_t *state, const char *nick,
                             const char *user_host, user_record_t *auth_user,
                             char *cmd_line) {
  char *sp_cmd;
  /* The commands that take a free-form tail (chanmode, chanset, +ban, -ban,
   * bans) or a fourth argument (+admin, +oper: flags / channels) get the
   * whole argument line, copied before strtok_r cuts it up. */
  char argbuf[SEAL_MAX_PLAINTEXT + 1];
  char *argline = NULL;
  {
    const char *cl = cmd_line;
    while (*cl == ' ')
      cl++;
    size_t vl = strcspn(cl, " ");
    static const char *const TAILED[] = {"chanmode", "chanset", "+ban", "-ban",
                                         "bans", "+admin", "+oper", NULL};
    for (int i = 0; TAILED[i]; i++) {
      if (strlen(TAILED[i]) == vl && strncasecmp(cl, TAILED[i], vl) == 0) {
        const char *a = cl + vl;
        while (*a == ' ')
          a++;
        if (strlen(a) < sizeof(argbuf)) {
          memcpy(argbuf, a, strlen(a) + 1);
          argline = argbuf;
        }
        break;
      }
    }
  }
  char *command = strtok_r(cmd_line, " ", &sp_cmd);
  char *arg1    = strtok_r(NULL,     " ", &sp_cmd);
  char *arg2    = strtok_r(NULL,     " ", &sp_cmd);
  char *arg3    = strtok_r(NULL,     " ", &sp_cmd);
  bool is_admin = command && auth_user->type == 'a';
  bool is_op    = command && auth_user->type == 'o';
  if (!command) {
    log_message(L_CMD, state, "[CMD_DEBUG] Empty command from %s.\n", user_host);
    secure_wipe(argbuf, sizeof(argbuf));
    return;
  }
  if (!is_admin && !is_op) {
    log_message(L_CMD, state, "[CMD_DEBUG] Auth failed for %s.\n", user_host);
    secure_wipe(argbuf, sizeof(argbuf));
    return;
  }
  /* flood cmd (§9.1): per user record, PRIVMSG and DCC together */
  if (botflood_cmd(state, auth_user, nick) != BF_OK) {
    log_message(L_CMD, state, "[CMD] Command from %s (%s) dropped: flood "
                              "limit\n", auth_user->name, user_host);
    secure_wipe(argbuf, sizeof(argbuf));
    return;
  }

  /* Every value a command stores lands in a '|'-delimited config line and
   * hub record (o|uuid|name|pubkey|add|last_seen|ts|), where a '|' shifts
   * the fields after it: `+usermask me x|add|0|<far future>` would plant a
   * timestamp that outranks any later -usermask. */
  const char *const toks[] = {command, arg1, arg2, arg3};
  bool has_delim = false;
  for (size_t i = 0; i < sizeof(toks) / sizeof(toks[0]); i++)
    if (toks[i] && strchr(toks[i], '|'))
      has_delim = true;
  if (argline && strchr(argline, '|'))
    has_delim = true;

  if (has_delim) {
    log_message(L_CMD, state, "[CMD] '|' in command from %s (%s); dropped\n",
                auth_user->name, user_host);
    irc_printf(state,
               "PRIVMSG %s :Error: '|' is not allowed in commands.\r\n", nick);
  } else {
    log_user_command(state, is_admin ? "CMD_ADMIN" : "CMD_OP", auth_user,
                     user_host, command, arg1, arg2, arg3);
    unsigned fails = config_save_failures();
    dispatch_user_command(state, nick, user_host, auth_user, is_admin, is_op,
                          command, arg1, arg2, arg3, argline);
    /* BA-2: a command that confirmed a change whose save failed says so, here
     * once for every command (the change holds until a restart) */
    if (config_save_failures() != fails && strcasecmp(command, "rekey") != 0) /* rekey says it itself (key UNCHANGED) */
      irc_printf(state, "PRIVMSG %s :Warning: the change could not be saved to disk (%s); "
                 "it holds until the bot restarts, saving is retried.\r\n", nick, config_save_why());
  }
  secure_wipe(argbuf, sizeof(argbuf));
}

/* Run an opened command.  For ~A2S (rk set) its replies to nick are sealed
 * under rk with the ~A2R context (botnick, nick) while it runs
 * (irc_client.c); the reply state is wiped afterwards either way.  A context
 * that cannot be built drops the command rather than answer in plaintext. */
static void a2_dispatch(bot_state_t *state, const char *nick,
                        const char *user_host, const char *botnick,
                        user_record_t *who, char *cmd_line,
                        const unsigned char *rk) {
  if (rk) {
    size_t al = a2_context(state->a2r.aad, sizeof(state->a2r.aad), A2R_LABEL,
                           botnick, nick, NULL);
    if (al == 0 || strlen(nick) >= sizeof(state->a2r.nick)) {
      log_message(L_CMD, state, "[CMD] ~A2S from %s: no reply context; "
                                "dropped\n", user_host);
      secure_wipe(&state->a2r, sizeof(state->a2r));
      return;
    }
    memcpy(state->a2r.key, rk, sizeof(state->a2r.key));
    state->a2r.aad_len = al;
    usnprintf(state->a2r.nick, sizeof(state->a2r.nick), "%s", nick);
    state->a2r.seq = 0;
    state->a2r.active = true;
  }
  run_user_command(state, nick, user_host, who, cmd_line);
  secure_wipe(&state->a2r, sizeof(state->a2r));
}

void commands_handle_private_message(bot_state_t *state, const char *nick,
                                     const char *user, const char *host,
                                     const char *dest, char *message) {
  if (irc_casecmp(dest, state->current_nick) != 0)
    return;

  char user_host[256];
  usnprintf(user_host, sizeof(user_host), "%s!%s@%s", nick, user, host);

  log_message(L_MSG, state, "[MSG] (%s): %s\n", user_host, message);

  /* --- Block 1: trusted-bot commands (~B2, bot_comms.c) --- */
  if (bot_comms_handle_privmsg(state, nick, user_host, message))
    return;

  /* --- Block 2: admin/oper (irchub/docs/passwordless.md §4) ---
   * ~A2A is the auth request, answered with a ~A2K lockbox and nothing else;
   * ~A2S carries a sealed command and gets sealed replies; a plain-reply ~A2
   * frame is refused (CM-8).  Anything else is unauthenticated and dropped
   * below. */
  /* §9.1: a host the msg / ctcp flood ignores (or quiet mode) gets nothing
   * from here on -- no auth reply, no command.  Authorised hosts never are. */
  if (botflood_host_ignored(state, user_host))
    return;
  if (strncmp(message, "~A2A ", 5) == 0) {
    /* not a command: counts against the host's msg flood */
    if (botflood_msg(state, user_host) != BF_OK)
      return;
    a2_handle_auth(state, nick, user_host, dest, message + 5);
    return;
  }

  char cmd_plaintext[SEAL_MAX_PLAINTEXT + 1];  /* decrypted command */
  char *cmd_line = NULL;
  user_record_t *auth_user = NULL;
  unsigned char rk[32];                        /* ~A2S reply key */
  bool sealed = strncmp(message, "~A2S ", 5) == 0;
  cmd_plaintext[0] = '\0';

  if (sealed) {
    auth_user = a2_open_command(state, nick, user_host, dest, NULL, message + 5, rk,
                                cmd_plaintext, &cmd_line);
  } else if (strncmp(message, "~A2 ", 4) == 0) {
    log_message(L_CMD, state, "[CMD] ~A2 from %s refused: commands must ask for sealed "
                              "replies (~A2S) since 2.5.7\n", user_host);
  }
  /* Nothing past this point may run for an unauthenticated sender. */
  if (auth_user && cmd_line)
    a2_dispatch(state, nick, user_host, dest, auth_user, cmd_line, rk);
  else {
    /* plain text, a retired frame (~A2 too), or a ~A2S that did not open:
     * all count against the host's msg flood */
    botflood_msg(state, user_host);
    log_message(L_CMD, state, "[CMD_DEBUG] Auth failed for %s.\n", user_host);
  }
  /* The decrypted command (channel keys, masks, hub addresses) never outlives
   * its processing; nothing points into it once dispatch has returned. */
  secure_wipe(cmd_plaintext, sizeof(cmd_plaintext));
  secure_wipe(rk, sizeof(rk));
}

bool commands_handle_dcc_line(bot_state_t *state, dcc_session_t *s,
                              char *line) {
  /* CM-8: only ~A2S; a plain-reply ~A2 frame ends the chat like any other
   * line that is not a sealed command */
  if (strncmp(line, "~A2S ", 5) != 0) {
    log_message(L_CMD, state, "[CMD] DCC line from %s (%s) is not a sealed "
                              "command (~A2S)\n", s->name, s->user_host);
    return false;
  }
  char cmd_plaintext[SEAL_MAX_PLAINTEXT + 1];
  char *cmd_line = NULL;
  unsigned char rk[32];
  cmd_plaintext[0] = '\0';
  /* Same checks as PRIVMSG (usermask, key, timestamp, replay), with the chat's
   * owner as the only key that may open it and the chat's nicks as the
   * context.  The chat was granted to an admin: a record demoted since then
   * ends it. */
  user_record_t *who = a2_open_command(state, s->nick, s->user_host,
                                       s->botnick, s->uuid, line + 5, rk,
                                       cmd_plaintext, &cmd_line);
  bool ok = who && cmd_line && who->type == 'a';
  if (ok) {
    s->last_active = time(NULL);
    state->dcc_reply = s;
    a2_dispatch(state, s->nick, s->user_host, s->botnick, who, cmd_line, rk);
    state->dcc_reply = NULL;
  }
  secure_wipe(cmd_plaintext, sizeof(cmd_plaintext));
  secure_wipe(rk, sizeof(rk));
  return ok;
}

/* Fingerprint of a user's key for listings, or "(no key)". */
static void user_key_fp(const user_record_t *u, char out[KEY_FP_LEN + 1]) {
  unsigned char pub[HUB_KEY_RAW_LEN];
  if (u->has_pubkey && crypto_pubkey_b64_decode(u->pubkey_b64, pub))
    crypto_key_fingerprint(pub, out);
  else
    usnprintf(out, KEY_FP_LEN + 1, "(no key)");
}

/* Validate a user public-key argument: the canonical 88-char key, not held
 * by any other active user (keys identify users on the hub).  `self` is the
 * record being re-keyed (NULL when adding).  Replies with the reason. */
static bool user_key_arg_ok(bot_state_t *state, const char *nick,
                            const char *key, const user_record_t *self,
                            const char *cmdname) {
  unsigned char raw[HUB_KEY_RAW_LEN];
  if (!key || !crypto_pubkey_b64_decode(key, raw)) {
    irc_printf(state,
               "PRIVMSG %s :Error: %s needs the user's public key — the "
               "88-char contents of their <ts>_<name>.public.b64. Ask them "
               "for it; 'help %s' shows how they make one.\r\n",
               nick, cmdname, cmdname);
    return false;
  }
  for (int i = 0; i < state->user_record_count; i++) {
    const user_record_t *o = &state->user_records[i];
    if (o == self || !o->is_active || !o->has_pubkey) continue;
    if (strcmp(o->pubkey_b64, key) == 0) {
      irc_printf(state,
                 "PRIVMSG %s :Error: that key already belongs to '%s'. Each "
                 "user needs their own keypair.\r\n", nick, o->name);
      return false;
    }
  }
  return true;
}

static void set_user_key(bot_state_t *state, user_record_t *u,
                         const char *key) {
  usnprintf(u->pubkey_b64, sizeof(u->pubkey_b64), "%s", key);
  u->has_pubkey = true;
  u->timestamp = lww_next_ts(u->timestamp);
  u->last_auth_reply = 0;
  config_write_with_state_pass(state);
  hub_client_push_admin_delta(state);
}

/* Shared by help +admin / +oper / chkey: how a user makes a keypair.
 * Each line stays well under the IRC line limit. */
static void help_keypair(bot_state_t *state, const char *nick) {
  static const char *const lines[] = {
    "<pubkey> is the user's 88-char public key. The user makes a keypair on "
    "their own machine, keeps the .private.b64 (chmod 600) for their IRC "
    "script, and sends you only the .public.b64 contents:",
    "  keygen <name>     (ircbot/utils/keygen or irchub/bin/keygen; writes "
    "<YYYYMMDDHHMMSS>_<name>.private.b64 and .public.b64)",
    "  or with openssl 1.1.1+:  umask 077; openssl genpkey -algorithm ED25519 "
    "-out ed.pem; openssl genpkey -algorithm X25519 -out x.pem",
    "  (openssl pkey -in ed.pem -outform DER | tail -c 32; openssl pkey -in "
    "x.pem -outform DER | tail -c 32) | openssl base64 -A > NAME.private.b64",
    "  (openssl pkey -in ed.pem -pubout -outform DER | tail -c 32; openssl "
    "pkey -in x.pem -pubout -outform DER | tail -c 32) | openssl base64 -A > "
    "NAME.public.b64",
    "  shred -u ed.pem x.pem    (or rm -f; the .pem files hold the private key)",
    NULL
  };
  for (int i = 0; lines[i]; i++) {
    irc_printf(state, "PRIVMSG %s :%s\r\n", nick, lines[i]);
  }
}

static void help_auth(bot_state_t *state, const char *nick) {
  static const char *const lines[] = {
    "Admins and opers sign in with their Curve25519 key; there are no "
    "passwords. Use a client script from ircbot/utils (irssi, hexchat, "
    "weechat, mIRC via bot-auth.exe, or the bot-auth CLI) pointed at your "
    ".private.b64.",
    "On the first command to a bot the script sends a signed ~A2A request; "
    "the bot answers with a ~A2K notice carrying its public key (the script "
    "shows its fingerprint). Commands then travel sealed as ~A2S frames and "
    "the bot's replies come back sealed too (~A2R); the script shows them "
    "decrypted, marked with a lock.",
    "Compare that fingerprint once with this bot's 'status' or the hub console's "
    "'bot list'. After a bot 'rekey', run /botforget <bot> so the script "
    "fetches the new key.",
    NULL
  };
  for (int i = 0; lines[i]; i++) {
    irc_printf(state, "PRIVMSG %s :%s\r\n", nick, lines[i]);
  }
}

/* admins (type 'a') / opers (type 'o'): every record of that type with its
 * key fingerprint and last-seen time. */
static void list_users(bot_state_t *state, const char *nick, char type) {
  const char *what = type == 'a' ? "admins" : "opers";
  /* Find max name width for alignment (min 8) */
  int name_w = 8;
  for (int i = 0; i < state->user_record_count; i++) {
    if (state->user_records[i].type != type) continue;
    int nl = (int)strlen(state->user_records[i].name);
    if (nl > name_w) name_w = nl;
  }
  irc_printf(state, "PRIVMSG %s :| ircbot %s %s\r\n", nick, BOT_VERSION, what);
  irc_printf(state, "PRIVMSG %s :+----------------------------------------------------------------------------\r\n", nick);
  int shown = 0, omitted = 0;
  const int cap = reply_row_cap(state);
  for (int i = 0; i < state->user_record_count; i++) {
    user_record_t *u = &state->user_records[i];
    if (u->type != type) continue;
    if (shown >= cap) { omitted++; continue; }
    char ts_buf[48];
    if (u->last_seen == 0) {
      usnprintf(ts_buf, sizeof(ts_buf), "never");
    } else {
      struct tm *tm = gmtime(&u->last_seen);
      if (tm) strftime(ts_buf, sizeof(ts_buf), "%Y-%m-%d %H:%M:%S UTC", tm);
      else    usnprintf(ts_buf, sizeof(ts_buf), "invalid");
    }
    char del_tag[16] = "";
    if (!u->is_active) usnprintf(del_tag, sizeof(del_tag), " [deleted]");
    char kfp[KEY_FP_LEN + 1];
    user_key_fp(u, kfp);
    /* user_flags plan U9: an admin's flags, an oper's channels */
    char acc[300];
    if (type == 'a') {
      const char *fl = access_user_flags(state, u->uuid);
      usnprintf(acc, sizeof(acc), "%s%s", fl[0] ? "+" : "", fl[0] ? fl : "(no flags)");
    } else {
      char cl[256];
      access_user_chans(state, u->uuid, cl, sizeof(cl));
      usnprintf(acc, sizeof(acc), "%s", cl[0] ? cl : "(no channels)");
    }
    irc_printf(state, "PRIVMSG %s :| %-*s  %s  key %s  (last seen: %s)%s\r\n",
               nick, name_w, u->name, acc, kfp, ts_buf, del_tag);
    shown++;
  }
  if (shown == 0)
    irc_printf(state, "PRIVMSG %s :| (no %s)\r\n", nick, what);
  reply_rows_omitted(state, nick, omitted, what);
  irc_printf(state, "PRIVMSG %s :`----------------------------------------------------------------------------\r\n", nick);
}

/* match <name|*>: the named user's (or every) active record and its masks. */
static void list_match(bot_state_t *state, const char *nick, const char *arg1) {
  /* Show active records for named user or * for all */
  bool match_all = (strcmp(arg1, "*") == 0);
  irc_printf(state, "PRIVMSG %s :| ircbot %s match%s\r\n", nick, BOT_VERSION,
             match_all ? " *" : "");
  irc_printf(state, "PRIVMSG %s :+----------------------------------------------------------------------------\r\n", nick);
  /* shown counts printed rows (a user line and each of its masks); once
   * the cap is reached the rest are only counted, for the closing note. */
  int shown = 0, omitted = 0;
  const int cap = reply_row_cap(state);
  for (int i = 0; i < state->user_record_count; i++) {
    user_record_t *u = &state->user_records[i];
    if (!match_all && strcasecmp(u->name, arg1) != 0) continue;
    if (!u->is_active) continue;
    if (shown >= cap) {
      omitted++;
      for (int j = 0; j < state->mask_record_count; j++)
        if (state->mask_records[j].is_active &&
            strcmp(state->mask_records[j].uuid, u->uuid) == 0)
          omitted++;
      continue;
    }
    char ts_buf[48];
    if (u->last_seen == 0) {
      usnprintf(ts_buf, sizeof(ts_buf), "never");
    } else {
      struct tm *tm_utc = gmtime(&u->last_seen);
      if (tm_utc) strftime(ts_buf, sizeof(ts_buf), "%Y-%m-%d %H:%M:%S UTC", tm_utc);
      else        usnprintf(ts_buf, sizeof(ts_buf), "invalid");
    }
    char kfp[KEY_FP_LEN + 1];
    user_key_fp(u, kfp);
    irc_printf(state, "PRIVMSG %s :| [%c] %-20s  key %s  (last seen: %s)\r\n",
               nick, u->type, u->name, kfp, ts_buf);
    shown++;
    for (int j = 0; j < state->mask_record_count; j++) {
      mask_record_t *m = &state->mask_records[j];
      if (strcmp(m->uuid, u->uuid) != 0) continue;
      if (!m->is_active) continue;
      if (shown >= cap) { omitted++; continue; }
      char used_buf[48];
      if (m->last_used == 0) {
        usnprintf(used_buf, sizeof(used_buf), "never");
      } else {
        struct tm *tm_used = gmtime(&m->last_used);
        if (tm_used) strftime(used_buf, sizeof(used_buf), "%Y-%m-%d %H:%M:%S UTC", tm_used);
        else         usnprintf(used_buf, sizeof(used_buf), "invalid");
      }
      irc_printf(state, "PRIVMSG %s :|   %s  (last used: %s)\r\n",
                 nick, m->mask, used_buf);
      shown++;
    }
  }
  /* If no user record found and not wildcard, check trusted bots */
  if (shown == 0 && !match_all) {
    for (int i = 0; i < state->trusted_bot_count; i++) {
      const trusted_bot_t *tb = &state->trusted_bots[i];
      const char *bot_mask = tb->mask, *bot_uuid = tb->uuid;
      long long bot_ts = (long long)tb->ts;
      char bot_nick[MAX_NICK];
      auth_trusted_bot_nick(tb, bot_nick);
      if (irc_casecmp(bot_nick, arg1) != 0) continue;
      /* Found a matching bot */
      char ts_buf[48];
      if (bot_ts == 0) {
        usnprintf(ts_buf, sizeof(ts_buf), "never");
      } else {
        time_t bts = (time_t)bot_ts;
        struct tm *tm_utc = gmtime(&bts);
        if (tm_utc) strftime(ts_buf, sizeof(ts_buf), "%Y-%m-%d %H:%M:%S UTC", tm_utc);
        else        usnprintf(ts_buf, sizeof(ts_buf), "invalid");
      }
      irc_printf(state, "PRIVMSG %s :| [b] %-20s  (last seen: %s)\r\n",
                 nick, bot_nick, ts_buf);
      if (bot_mask[0])
        irc_printf(state, "PRIVMSG %s :|   mask: %s\r\n", nick, bot_mask);
      if (bot_uuid[0])
        irc_printf(state, "PRIVMSG %s :|   uuid: %s\r\n", nick, bot_uuid);
      if (tb->has_pub) {
        char bfp[KEY_FP_LEN + 1];
        crypto_key_fingerprint(tb->pub, bfp);
        irc_printf(state, "PRIVMSG %s :|   key : %s\r\n", nick, bfp);
      } else {
        irc_printf(state, "PRIVMSG %s :|   key : (none on file)\r\n", nick);
      }
      const char *hub_str = (state->hub_connected && state->current_hub[0])
                            ? state->current_hub : "none";
      irc_printf(state, "PRIVMSG %s :|   hub : %s\r\n", nick, hub_str);
      shown++;
      break;
    }
  }
  if (shown == 0 && !match_all)
    irc_printf(state, "PRIVMSG %s :| unknown user: %s\r\n", nick, arg1);
  reply_rows_omitted(state, nick, omitted, "records");
  irc_printf(state, "PRIVMSG %s :`----------------------------------------------------------------------------\r\n", nick);
}

/* ---- admins / opers / match: network-wide activity ----------------------
 * The command asks the hub for its last-seen / last-used times
 * (CMD_ACTIVITY_QUERY) and is parked until the answer, or
 * ACTIVITY_QUERY_TIMEOUT, whichever comes first; the IRC loop keeps running
 * meanwhile.  The hub's times are max-merged into the local records, so every
 * row shows max(hub, local); with no hub or no answer, the local times. */

static void activity_render(bot_state_t *state, const char *nick,
                            actq_kind_t kind, const char *arg) {
  if (kind == ACTQ_MATCH)
    list_match(state, nick, arg);
  else
    list_users(state, nick, kind == ACTQ_ADMINS ? 'a' : 'o');
}

/* Ask the hub and park the command.  False when it must be answered now:
 * no hub, no free slot, or nothing the hub could add. */
static bool activity_park(bot_state_t *state, const char *nick,
                          actq_kind_t kind, const char *arg) {
  if (!state->hub_authenticated || state->hub_fd == -1) return false;
  activity_query_t *q = NULL;
  for (int i = 0; i < MAX_ACTIVITY_QUERIES && !q; i++)
    if (!state->activity_queries[i].active) q = &state->activity_queries[i];
  if (!q || strlen(nick) >= sizeof(q->nick) ||
      (arg && strlen(arg) >= sizeof(q->arg)))
    return false;

  char what[64];
  if (kind != ACTQ_MATCH) {
    usnprintf(what, sizeof(what), "users");
  } else if (strcmp(arg, "*") == 0) {
    usnprintf(what, sizeof(what), "masks|*");
  } else {
    const user_record_t *u = NULL;
    for (int i = 0; i < state->user_record_count && !u; i++)
      if (state->user_records[i].is_active &&
          strcasecmp(state->user_records[i].name, arg) == 0)
        u = &state->user_records[i];
    if (!u) return false; /* a trusted bot, or unknown: local only */
    usnprintf(what, sizeof(what), "masks|%s", u->uuid);
  }

  unsigned char rnd[8];
  if (RAND_bytes(rnd, sizeof(rnd)) != 1) return false;
  char id[ACTIVITY_REQ_ID_MAX + 1];
  for (size_t i = 0; i < sizeof(rnd); i++)
    usnprintf(id + 2 * i, 3, "%02x", rnd[i]);
  char payload[128];
  usnprintf(payload, sizeof(payload), "%s|%s", id, what);
  if (!hub_client_send_activity_query(state, payload)) return false;

  memset(q, 0, sizeof(*q));
  q->active = true;
  usnprintf(q->id, sizeof(q->id), "%s", id);
  q->kind = kind;
  usnprintf(q->arg, sizeof(q->arg), "%s", arg ? arg : "");
  usnprintf(q->nick, sizeof(q->nick), "%s", nick);
  q->dcc = state->dcc_reply;
  q->dcc_token = q->dcc ? q->dcc->token : 0;
  q->a2r = state->a2r; /* a ~A2S command's reply key; wiped when answered */
  q->deadline = time(NULL) + ACTIVITY_QUERY_TIMEOUT;
  log_message(L_DEBUG, state, "[ACTIVITY] query %s sent (%s)\n", id, what);
  return true;
}

static void activity_run(bot_state_t *state, const char *nick,
                         actq_kind_t kind, const char *arg) {
  if (!activity_park(state, nick, kind, arg))
    activity_render(state, nick, kind, arg);
}

/* Answer a parked command in the context it arrived in, then wipe it.  A
 * command from a DCC chat that has closed since is dropped. */
static void activity_finish(bot_state_t *state, activity_query_t *q) {
  bool dcc_gone = q->dcc && (q->dcc->phase != DCC_OPEN ||
                             q->dcc->token != q->dcc_token);
  if (!dcc_gone) {
    a2r_ctx_t saved_a2r = state->a2r;
    dcc_session_t *saved_dcc = state->dcc_reply;
    state->a2r = q->a2r;
    state->dcc_reply = q->dcc;
    activity_render(state, q->nick, q->kind, q->arg);
    state->a2r = saved_a2r;
    state->dcc_reply = saved_dcc;
    secure_wipe(&saved_a2r, sizeof(saved_a2r));
  }
  secure_wipe(q, sizeof(*q));
}

/* Max-merge one hub-reported time into a local one (in memory only: the
 * next config flush persists it along with anything else). */
static void activity_merge(time_t *slot, const char *ts_s, time_t now) {
  char *end = NULL;
  long long ts = strtoll(ts_s, &end, 10);
  if (!end || *end != '\0' || ts <= 0 || ts > (long long)now + ACTIVITY_MAX_FUTURE)
    return;
  if ((time_t)ts > *slot) *slot = (time_t)ts;
}

/* CMD_ACTIVITY_REPLY: "<req_id>|<more>" then a|uuid|ts / m|uuid|mask|ts. */
void commands_activity_reply(bot_state_t *state, char *payload) {
  char *save = NULL;
  char *hdr = strtok_r(payload, "\n", &save);
  char *bar = hdr ? strchr(hdr, '|') : NULL;
  if (!bar) return;
  *bar = '\0';
  bool more = strcmp(bar + 1, "0") != 0;
  activity_query_t *q = NULL;
  for (int i = 0; i < MAX_ACTIVITY_QUERIES && !q; i++)
    if (state->activity_queries[i].active &&
        strcmp(state->activity_queries[i].id, hdr) == 0)
      q = &state->activity_queries[i];
  if (!q) return; /* timed out already, or not ours */

  time_t now = time(NULL);
  for (char *line = strtok_r(NULL, "\n", &save); line;
       line = strtok_r(NULL, "\n", &save)) {
    /* uuid is field 1; the time is always the last field, so a mask may
     * hold a '|' of its own. */
    char *f1 = strchr(line, '|');
    char *last = strrchr(line, '|');
    if (!f1 || line[1] != '|' || last == f1 || last - f1 - 1 < 36) continue;
    char uuid[37];
    memcpy(uuid, f1 + 1, 36);
    uuid[36] = '\0';
    if (line[0] == 'a' && last == f1 + 37) {
      for (int i = 0; i < state->user_record_count; i++)
        if (strcmp(state->user_records[i].uuid, uuid) == 0)
          activity_merge(&state->user_records[i].last_seen, last + 1, now);
    } else if (line[0] == 'm' && f1[37] == '|' && last > f1 + 38) {
      *last = '\0';
      const char *mask = f1 + 38;
      for (int i = 0; i < state->mask_record_count; i++)
        if (strcmp(state->mask_records[i].uuid, uuid) == 0 &&
            strcasecmp(state->mask_records[i].mask, mask) == 0)
          activity_merge(&state->mask_records[i].last_used, last + 1, now);
    }
  }
  if (!more) activity_finish(state, q);
}

/* Answer, from local times, every parked command the hub did not. */
void commands_activity_tick(bot_state_t *state, time_t now) {
  for (int i = 0; i < MAX_ACTIVITY_QUERIES; i++) {
    activity_query_t *q = &state->activity_queries[i];
    if (!q->active || now < q->deadline) continue;
    log_message(L_DEBUG, state, "[ACTIVITY] query %s: no hub answer, "
                                "showing local times\n", q->id);
    activity_finish(state, q);
  }
}

/* chname: the new name of a bot is its IRC nick, so it must be one the ircd
 * takes (a literal format, so irc_printf's arguments are checked). */
static void say_bad_rfc_nick(bot_state_t *state, const char *nick,
                             const char *name) {
  irc_printf(state,
             "PRIVMSG %s :Error: '%s' is not a valid IRC nick: a letter or one "
             "of []\\`_^{} first, then letters, digits, those or '-'.\r\n",
             nick, name);
}

/* ---- Admin flags (irchub docs/plans/2026-10-16_user_flags_plan.md §2) ----
 * The flag each admin command needs on a bot ('a' passes every check).
 * 'x' = the target user's role decides (+a for an admin, +o for an oper).
 * 0 = none: views, help, and dcc (a DCC chat only carries commands, each of
 * which is checked here). */
static const struct {
  const char *name;
  char        flag;
} BOT_CMD_FLAGS[] = {
  {"die", 'b'},      {"jump", 'b'},      {"+bot", 'b'},      {"-bot", 'b'},
  {"givenick", 'b'}, {"chnick", 'b'},    {"rekey", 'b'},
  {"+server", 's'},  {"-server", 's'},
  {"join", 'c'},     {"part", 'c'},      {"op", 'c'},        {"invite", 'c'},
  {"unban", 'c'},    {"key", 'c'},       {"chanmode", 'c'},  {"chanset", 'c'},
  {"+ban", 'c'},     {"-ban", 'c'},
  {"+hub", 'h'},     {"-hub", 'h'},      {"setlog", 'h'},    {"getlog", 'h'},
  {"update", 'u'},
  {"+admin", 'a'},   {"-admin", 'a'},    {"chattr", 'a'},
  {"+oper", 'o'},    {"-oper", 'o'},     {"chanoper", 'o'},
  {"+usermask", 'x'}, {"-usermask", 'x'}, {"chkey", 'x'},
};

static const char *bot_flag_word(char f) {
  switch (f) {
  case 'a': return "full admin";
  case 'b': return "bots";
  case 'c': return "channels";
  case 'h': return "hub";
  case 'o': return "opers";
  case 's': return "servers";
  case 'u': return "upgrades";
  default:  return "?";
  }
}

/* An active user record by name, or NULL. */
static user_record_t *user_by_name(bot_state_t *state, const char *name) {
  for (int i = 0; name && i < state->user_record_count; i++)
    if (state->user_records[i].is_active && strcasecmp(state->user_records[i].name, name) == 0)
      return &state->user_records[i];
  return NULL;
}

/* Channel commands also take stored #/& names when offline or when the
 * current server has a narrower list. Only unprefixed names get a '#'. */
static bool explicit_chan_arg(const bot_state_t *state, const char *arg) {
  return arg && (arg[0] == '#' || arg[0] == '&' || isupport_is_channel(state, arg));
}

/* The flag this command line needs from admin `me`, 0 for none (a view, your
 * own key, or a target that does not exist -- the command answers that). */
static char bot_cmd_flag(bot_state_t *state, const user_record_t *me, const char *command,
                         const char *arg1) {
  char f = 0;
  for (size_t i = 0; i < sizeof(BOT_CMD_FLAGS) / sizeof(BOT_CMD_FLAGS[0]); i++)
    if (strcasecmp(command, BOT_CMD_FLAGS[i].name) == 0) f = BOT_CMD_FLAGS[i].flag;
  if (strcasecmp(command, "chnick") == 0) {
    /* a rename of a user record follows the target's role like 'x'; a bot's
     * own nick or a trusted bot stays +b */
    const user_record_t *ct = arg1 && irc_casecmp(state->target_nick, arg1) != 0
                                  ? user_by_name(state, arg1) : NULL;
    return !ct ? f : ct->type == 'a' ? 'a' : 'o';
  }
  if (f != 'x') return f;
  if (strcasecmp(command, "chkey") == 0) {
    if (isupport_is_channel(state, arg1)) return 'c';              /* chkey #chan <key> */
    if (me && arg1 && strcasecmp(arg1, me->name) == 0) return 0;  /* your own key */
  }
  const user_record_t *t = user_by_name(state, arg1);
  return !t ? 0 : t->type == 'a' ? 'a' : 'o';
}

/* Whether admin `me` holds the flag (or +a). */
static bool bot_has_flag(bot_state_t *state, const user_record_t *me, char f) {
  return !f || (me && access_user_has_flag(state, me->uuid, f));
}

/* op / invite / unban / key for an admin (+c, checked by the gate) or an oper
 * on a channel it is bound to (user_flags plan U7/U8, §4.2).  This bot acts
 * when it can; otherwise the hub's channel-request election is asked (the
 * answer comes back as CMD_USER_CHAN_RESULT), and with no hub every trusted
 * bot over ~B2.  key never needs anyone: this bot holds every channel's key. */
/* CM-2: the nick op/invite must act on.  Typed on IRC it is the sender; in a
 * DCC chat it is the owner's nick as tracked since the offer (dcc_note_nick),
 * refused when that is unknown (QUIT / a NICK not followed) or when a channel
 * roster shows that nick under another user@host. */
static const char *chat_target_nick(bot_state_t *state, const char *nick) {
  const dcc_session_t *s = state->dcc_reply;
  if (!s) return nick;
  if (!s->cur_known) return NULL;
  const char *want = strchr(s->user_host, '!');
  want = want ? want + 1 : s->user_host;
  for (const chan_t *c = state->chanlist; c; c = c->next) {
    for (int i = 0; i < c->roster_count; i++) {
      if (irc_casecmp(c->roster[i].nick, s->cur_nick) != 0) continue;
      const char *bang = strchr(c->roster[i].hostmask, '!');
      const char *have = bang ? bang + 1 : c->roster[i].hostmask;
      if (irc_casecmp(have, want) != 0) return NULL;
    }
  }
  return s->cur_nick;
}

static void user_chan_command(bot_state_t *state, const char *nick, const char *user_host,
                              const user_record_t *me, const char *kind, const char *arg1) {
  if (!arg1 || !arg1[0]) {
    irc_printf(state, "PRIVMSG %s :Syntax: %s <#channel>\r\n", nick, kind);
    return;
  }
  char chan[MAX_CHAN];
  if (usnprintf(chan, sizeof(chan), "%s%s", explicit_chan_arg(state, arg1) ? "" : "#",
               arg1) >= (int)sizeof(chan) ||
      !access_chan_name_ok(chan)) {
    irc_printf(state, "PRIVMSG %s :Error: '%s' is not a channel.\r\n", nick, arg1);
    return;
  }
  if (!me) return;
  if (me->type == 'o' && !access_user_chan_ok(state, me->uuid, chan)) {
    irc_printf(state, "PRIVMSG %s :Error: you have no access to %s.\r\n", nick, chan);
    log_message(L_CMD, state, "[CMD] %s refused '%s %s': not bound to it\n", me->name, kind,
                chan);
    return;
  }
  chan_t *c = channel_find(state, chan);
  if (!c || !c->is_managed) {
    irc_printf(state, "PRIVMSG %s :Error: %s is not a managed channel.\r\n", nick, chan);
    return;
  }
  if (strcmp(kind, "key") == 0) {
    if (c->key[0])
      irc_printf(state, "PRIVMSG %s :Key for %s: %s\r\n", nick, chan, c->key);
    else
      irc_printf(state, "PRIVMSG %s :No key is stored for %s.\r\n", nick, chan);
    return;
  }
  const char *tn = nick; /* who op / invite act on */
  if (strcmp(kind, "op") == 0 || strcmp(kind, "invite") == 0) {
    tn = chat_target_nick(state, nick);
    if (!tn) {
      irc_printf(state, "PRIVMSG %s :Error: I cannot tell which IRC nick is yours any more "
                        "(it changed or quit since this chat opened); send '%s %s' by "
                        "PRIVMSG instead.\r\n", nick, kind, chan);
      log_message(L_CMD, state, "[CMD] %s refused '%s %s' from DCC: owner nick unknown\n",
                  me->name, kind, chan);
      return;
    }
  }
  bool can = c->status == C_IN && c->i_am_opped;
  if (can) {
    if (strcmp(kind, "op") == 0) {
      irc_printf(state, "MODE %s +o %s\r\n", chan, tn);
    } else if (strcmp(kind, "invite") == 0) {
      irc_printf(state, "INVITE %s %s\r\n", tn, chan);
      irc_printf(state, "PRIVMSG %s :Inviting you to %s\r\n", nick, chan);
    } else {
      chan_access_service(state, "", CHAN_REQ_UNBAN, chan, me->uuid, NULL, user_host, NULL);
      irc_printf(state, "PRIVMSG %s :Lifting the bans on %s that match you.\r\n", nick, chan);
    }
    return;
  }
  /* Escalate: the hub (one elected bot does it), else the trusted bots */
  if (hub_client_send_user_chan_request(state, kind, chan, me->uuid, tn, user_host)) {
    irc_printf(state, "PRIVMSG %s :I am not opped in %s; asked the network.\r\n", nick, chan);
    return;
  }
  bot_comms_user_chan_fallback(state, kind, chan, tn, user_host, me->uuid);
  irc_printf(state, "PRIVMSG %s :I am not opped in %s; asked the other bots.\r\n", nick, chan);
}

/* Word n (0-based) of a space-separated line, or "" (cap bytes with NUL). */
static void nth_word(const char *line, int n, char *out, size_t cap) {
  out[0] = '\0';
  const char *p = line ? line : "";
  for (int i = 0; *p; i++) {
    while (*p == ' ') p++;
    size_t l = strcspn(p, " ");
    if (!l) break;
    if (i == n) {
      usnprintf(out, cap, "%.*s", (int)(l < cap ? l : cap - 1), p);
      return;
    }
    p += l;
  }
}

/* A channel-bound oper also reserves a wildcard tombstone. */
static bool oper_bindings_fit(int existing, int count, const char *first) {
  return existing + count + (strcmp(first, "*") != 0) <= MAX_CHAN_BINDS;
}

/* Plan R2: whether uuid is the last live admin holding +a. */
static bool last_full_admin(bot_state_t *state, const char *uuid) {
  if (!strchr(access_user_flags(state, uuid), 'a')) return false;
  for (int i = 0; i < state->user_record_count; i++) {
    const user_record_t *u = &state->user_records[i];
    if (u->is_active && u->type == 'a' && strcmp(u->uuid, uuid) != 0 &&
        strchr(access_user_flags(state, u->uuid), 'a'))
      return false;
  }
  return true;
}

/* help op / invite / unban / key (admins and opers alike). */
static void help_user_chan(bot_state_t *state, const char *nick, const char *cmd) {
  if (strcasecmp(cmd, "op") == 0)
    irc_printf(state, "PRIVMSG %s :Syntax: op <#channel> - Get operator status on a channel "
                      "(asks the network if this bot is not opped there).\r\n", nick);
  else if (strcasecmp(cmd, "invite") == 0)
    irc_printf(state, "PRIVMSG %s :Syntax: invite <#channel> - Invite yourself to a channel "
                      "(asks the network if this bot is not opped there).\r\n", nick);
  else if (strcasecmp(cmd, "unban") == 0)
    irc_printf(state, "PRIVMSG %s :Syntax: unban <#channel> - Lift the bans on a channel that "
                      "match you (asks the network if this bot is not opped there).\r\n", nick);
  else
    irc_printf(state, "PRIVMSG %s :Syntax: key <#channel> - The channel's key, sent to you "
                      "(sealed, as every reply).\r\n", nick);
  irc_printf(state, "PRIVMSG %s :  Admins: needs +c.  Opers: the channels you are bound to "
                    "(help shows them).\r\n", nick);
}

static const char * const HUB_ONLY_CMDS[] = {
  "+admin", "-admin", "+oper", "-oper", "chattr", "chanoper",
  "+usermask", "-usermask",
  "+bot", "-bot",
  "join", "part",
  "chkey",
  "chanmode", "chanset", "+ban", "-ban", /* modes.md §5.2 */
  /* +hub / -hub are intentionally NOT here: hub membership is a
   * bot-local connection concern (the hub-only-mutation boundary
   * covers mesh-replicated records, not which hubs this bot dials),
   * and with per-hub keypairs adding a hub must work even under
   * opt 'h'. */
  NULL
};

/* help (admin): the commands this admin may run here, by row; opt 'h' hides
 * the ones that must go through the hub console.  A target-dependent command
 * ('x') shows for +a or +o (chkey always: your own key needs no flag). */
static void help_admin_list(bot_state_t *state, const char *nick, const user_record_t *me) {
  static const char *const ROWS[][12] = {
    {"die", "jump", "op", "invite", "unban", "key", "join", "part", "status", "givenick",
     "chnick", NULL},
    {"+server", "-server", "servers", "bots", "admins", "opers", "match", "dcc", NULL},
    {"+admin", "-admin", "chattr", "+oper", "-oper", "chanoper", "+usermask", "-usermask",
     "chkey", NULL},
    {"+bot", "-bot", "+hub", "-hub", "rekey", NULL},
    {"chanmode", "chanset", "+ban", "-ban", "bans", NULL},
    {"setlog", "getlog", "update", "help", NULL},
  };
  bool hub_only = is_opt_set(state, OPT_HUB_ONLY_MUTATIONS);
  for (size_t r = 0; r < sizeof(ROWS) / sizeof(ROWS[0]); r++) {
    char line[256];
    size_t o = 0;
    line[0] = '\0';
    for (int k = 0; ROWS[r][k]; k++) {
      const char *c = ROWS[r][k];
      bool hidden = false;
      for (int h = 0; hub_only && HUB_ONLY_CMDS[h] && !hidden; h++) hidden = strcmp(c, HUB_ONLY_CMDS[h]) == 0;
      if (hidden) continue;
      char f = 0;
      for (size_t i = 0; i < sizeof(BOT_CMD_FLAGS) / sizeof(BOT_CMD_FLAGS[0]); i++)
        if (strcmp(c, BOT_CMD_FLAGS[i].name) == 0) f = BOT_CMD_FLAGS[i].flag;
      bool ok = f == 'x' ? (strcmp(c, "chkey") == 0 || bot_has_flag(state, me, 'a') ||
                            bot_has_flag(state, me, 'o'))
                         : bot_has_flag(state, me, f);
      if (!ok) continue;
      int w = usnprintf(line + o, sizeof(line) - o, "%s%s", o ? ", " : "", c);
      if (w > 0 && (size_t)w < sizeof(line) - o) o += (size_t)w;
    }
    if (o) irc_printf(state, "PRIVMSG %s : |   %s\r\n", nick, line);
  }
  if (hub_only)
    irc_printf(state, "PRIVMSG %s : |   (hub-only-mutation mode: users, masks, keys, channels "
                      "via the hub console)\r\n", nick);
  if (me) {
    const char *fl = access_user_flags(state, me->uuid);
    irc_printf(state, "PRIVMSG %s : |   your flags: %s%s\r\n", nick, fl[0] ? "+" : "",
               fl[0] ? fl : "none (views only)");
  }
}

/* The admin/oper command tree, split out of commands_handle_private_message
 * so the caller wipes the decrypted command after every return path here.
 * command/arg1..arg3 point into the caller's cmd_plaintext. */
static void dispatch_user_command(bot_state_t *state, const char *nick,
                                  const char *user_host,
                                  user_record_t *auth_user, bool is_admin,
                                  bool is_op, char *command, char *arg1,
                                  char *arg2, char *arg3, char *argline) {
  if (strcasecmp(command, "chkey") == 0 && isupport_is_channel(state, arg1) &&
      user_by_name(state, arg1)) {
    irc_printf(state, "PRIVMSG %s :Error: ambiguous chkey target; rename the user or use chanmode.\r\n",
               nick);
    return;
  }
  if (is_admin) {
    /* opt 'h' (OPT_HUB_ONLY_MUTATIONS): when set by the network, the bot
     * refuses local mutation of hub-authoritative records.  These commands
     * must be performed on the hub console instead.  Help text also hides them. */
    if (is_opt_set(state, OPT_HUB_ONLY_MUTATIONS)) {
      for (int i = 0; HUB_ONLY_CMDS[i]; i++) {
        if (strcasecmp(command, HUB_ONLY_CMDS[i]) == 0) {
          irc_printf(state,
                     "PRIVMSG %s :Error: '%s' is disabled — network is in "
                     "hub-only-mutation mode (opt 'h'). Use the hub console.\r\n",
                     nick, HUB_ONLY_CMDS[i]);
          return;
        }
      }
    }

    /* admin flags (plan R4): every command this bot runs is checked here */
    char need_flag = bot_cmd_flag(state, auth_user, command, arg1);
    if (!bot_has_flag(state, auth_user, need_flag)) {
      irc_printf(state, "PRIVMSG %s :Error: '%s' needs +%c (%s).\r\n", nick, command,
                 need_flag, bot_flag_word(need_flag));
      log_message(L_CMD, state, "[CMD] %s refused '%s': needs +%c\n",
                  auth_user ? auth_user->name : nick, command, need_flag);
      return;
    }

    if (strcasecmp(command, "die") == 0) {
      irc_printf(state, "QUIT :Sayonara.\r\n");
      state->status |= S_DIE;
    } else if (strcasecmp(command, "dcc") == 0) {
      if (state->dcc_reply)
        irc_printf(state, "PRIVMSG %s :You are already in a DCC chat with "
                          "me.\r\n", nick);
      else
        dcc_offer(state, nick, user_host, auth_user);
    } else if (strcasecmp(command, "jump") == 0) {
      if (arg1) {
        /* Jump to a named server: host:port as listed when a port is given
         * (servers on one host differ by port), else the first slot of that
         * host whatever its port. */
        char arg_host[256];
        bool arg_port = jump_host_split(arg1, arg_host, sizeof(arg_host));
        int target_idx = -1;
        for (int i = 0; i < state->server_count && target_idx < 0; i++)
          if (arg_port && strcasecmp(arg1, state->server_list[i]) == 0) target_idx = i;
        for (int i = 0; i < state->server_count && target_idx < 0; i++) {
          if (arg_port) break;
          char srv_host[256];
          jump_host_split(state->server_list[i], srv_host, sizeof(srv_host));
          if (strcasecmp(arg_host, srv_host) == 0) target_idx = i;
        }
        char jh[POOL_HOST_MAX + 1];
        int jp = 0;
        bool jparsed = target_idx == -1 && state->hub_count > 0 &&
                       pool_hostport_parse(arg1, jh, sizeof(jh), &jp);
        /* host only: a pool entry on that host at any port (nightly
         * 2026-12-01: a new entry not yet in the order was taken for an
         * outside host and dialed on the default ports) */
        if (jparsed && pool_entry_outside_order(state, jh, arg_port ? jp : 0)) {
          /* a pool server the hubs' order leaves out: maxperhost, or the
           * order naming it is not here yet */
          irc_printf(state, "PRIVMSG %s :Error: %s is not in my server order (maxperhost for "
                            "this host, or a new server: try again in a few seconds).\r\n",
                     nick, arg1);
        } else if (jparsed) {
          /* Hub-managed: an operator override to a host outside the pool,
           * dialed once and not added to it (plan §5.6). */
          usnprintf(state->jump_once, sizeof(state->jump_once), "%s", arg1);
          irc_printf(state, "QUIT :Jumping to %s...\r\n", arg1);
          irc_disconnect(state);
          state->last_irc_attempt = 0;
        } else if (target_idx == -1) {
          irc_printf(state, "PRIVMSG %s :Error: Server '%s' not in list.\r\n",
                     nick, arg1);
        } else {
          /* An explicit jump overrides any ban/throttle hold on the target. */
          char held[64];
          irc_server_block_desc(state, target_idx, held, sizeof(held));
          if (held[0])
            log_message(L_INFO, state, "[BAN] %s: hold (%s) cleared by jump.\n",
                        state->server_list[target_idx], held);
          irc_server_block_clear(state, target_idx);
          state->current_server_index = target_idx;
          /* hub-managed: the load-based pick would ignore the cursor */
          state->jump_slot1 = target_idx + 1;
          state->jump_why = "jump";
          irc_printf(state, "QUIT :Jumping to %s...\r\n", arg1);
          irc_disconnect(state);
        }
      } else {
        /* the help says "the next server": hub-managed, the load-based pick
         * would take the first free slot again, usually the one just left (BB-7) */
        if (state->hub_count > 0 && !pool_local_fallback(state)) {
          int nx = pool_next_slot(state, time(NULL));
          if (nx >= 0) {
            state->current_server_index = nx;
            state->jump_slot1 = nx + 1;
            state->jump_why = "jump";
          }
        }
        irc_printf(state, "QUIT :Jumping servers...\r\n");
        irc_disconnect(state);
      }
    } else if (strcasecmp(command, "join") == 0) {
      char channel_name[MAX_CHAN];
      if (!arg1) {
        irc_printf(state, "PRIVMSG %s :Syntax: join <#channel>\r\n", nick);
        return;
      }
      int cn_len = explicit_chan_arg(state, arg1)
                       ? usnprintf(channel_name, sizeof(channel_name), "%s", arg1)
                       : usnprintf(channel_name, sizeof(channel_name), "#%s", arg1);
      /* a cut name must not pass as a different, shorter channel (CM-5) */
      if (cn_len < 0 || (size_t)cn_len >= sizeof(channel_name) ||
          !valid_chan_name(channel_name, strlen(channel_name))) {
        irc_printf(state, "PRIVMSG %s :Error: %.64s is not a channel name.\r\n", nick,
                   arg1);
        return;
      }
      if (arg2 && !chancmd_key_ok(arg2)) {
        irc_printf(state, "PRIVMSG %s :Error: that is not a usable channel key.\r\n", nick);
        return;
      }
      chan_t *c = channel_find(state, channel_name);
      if (c && c->is_managed) {
        irc_printf(state,
                   "PRIVMSG %s :Error: Channel %s is already in my list.\r\n",
                   nick, channel_name);
        return;
      }
      /* Past any stamp this channel had (a part in this same second), so
       * the newest of the two wins everywhere. */
      time_t prev_ts = c ? c->timestamp : 0;
      if (!c) {
        c = channel_add(state, channel_name);
        if (!c) {
          irc_printf(state, "PRIVMSG %s :Error: no room for another channel.\r\n", nick);
          return;
        }
      }
      if (arg2)
        usnprintf(c->ckey, MAX_KEY, "%s", arg2);
      c->is_managed = true;      // Mark as managed for syncing
      c->timestamp = lww_next_ts(prev_ts > c->l_ts ? prev_ts : c->l_ts);
      chan_key_refresh(c);
      log_message(L_DEBUG, state, "[JOIN] Channel %s: re-enabled ts=%ld\n",
                  channel_name, (long)c->timestamp);
      config_write_with_state_pass(state); /* pushes to the hub as well */
      irc_printf(state, "PRIVMSG %s :JOIN %s and saving config file.\r\n", nick,
                 arg1);
    } else if (strcasecmp(command, "part") == 0) {
      if (!arg1) {
        irc_printf(state, "PRIVMSG %s :Syntax: part <#channel>\r\n", nick);
        return;
      }
      char channel_name[MAX_CHAN];
      int cn_len = usnprintf(channel_name, sizeof(channel_name), "%s%s",
                             explicit_chan_arg(state, arg1) ? "" : "#", arg1);
      if (cn_len < 0 || (size_t)cn_len >= sizeof(channel_name) ||
          !valid_chan_name(channel_name, strlen(channel_name))) {
        irc_printf(state, "PRIVMSG %s :Error: %.64s is not a channel name.\r\n", nick,
                   arg1);
        return;
      }
      chan_t *c = channel_find(state, channel_name);
      if (c) {
        // Soft delete - mark as unmanaged instead of removing
        c->is_managed = false;
        c->timestamp = lww_next_ts(c->timestamp > c->l_ts ? c->timestamp : c->l_ts);
        chan_learned_forget(c); /* what it saw goes with it (no tombstone) */
        /* its oper bindings go too, at the same stamp (user_flags U6) */
        access_chan_cascade(state, channel_name, c->timestamp);
        log_message(L_DEBUG, state, "[PART-OP] Channel %s: soft delete ts=%ld\n",
                    channel_name, (long)c->timestamp);
        irc_printf(state, "PART %s\r\n", channel_name);
        config_write_with_state_pass(state);
      } else {
        irc_printf(state, "PRIVMSG %s :Error: Channel %s is not in my list.\r\n",
                   nick, channel_name);
      }
    } else if (strcasecmp(command, "op") == 0 || strcasecmp(command, "invite") == 0 ||
               strcasecmp(command, "unban") == 0 || strcasecmp(command, "key") == 0) {
      char kind[8];
      usnprintf(kind, sizeof(kind), "%s", command);
      for (char *k = kind; *k; k++) *k = (char)tolower((unsigned char)*k);
      user_chan_command(state, nick, user_host, auth_user, kind, arg1);
    } else if (strcasecmp(command, "+bot") == 0) {
      if (state->hub_count > 0) {
        irc_printf(state,
                   "PRIVMSG %s :Error: Bot management disabled when hub is configured. "
                   "Bot additions/deletions must be performed on the hub.\r\n",
                   nick);
        return;
      }
      /* +bot <nick!user@host> <uuid> <pubkey> — all three come from the
       * other bot's 'status' output.  The key is what ~B2 is sealed with. */
      if (!arg1 || !arg2 || !arg3) {
        irc_printf(state,
                   "PRIVMSG %s :Syntax: +bot <nick!user@host> <uuid> <pubkey> "
                   "- copy the UUID and Pubkey lines from that bot's "
                   "'status'.\r\n", nick);
        return;
      }
      trusted_bot_t nb;
      memset(&nb, 0, sizeof(nb));
      /* the escaped mask must fit as the loader reads it (review RCG-1) */
      char esc_chk[MAX_MASK_LEN];
      if (!field_escape(arg1, esc_chk, sizeof(nb.mask)) || !strchr(arg1, '!') ||
          !strchr(arg1, '@')) {
        irc_printf(state, "PRIVMSG %s :Error: mask must be nick!user@host "
                          "(max %d chars).\r\n", nick, MAX_MASK_LEN - 1);
        return;
      }
      /* Same 8-4-4-4-12 hex shape the loader (is_uuid_field) accepts, so a
       * saved b| line is never dropped at the next start. */
      bool uuid_ok = strlen(arg2) == 36;
      for (size_t k = 0; uuid_ok && k < 36; k++) {
        bool dash = (k == 8 || k == 13 || k == 18 || k == 23);
        char c = arg2[k];
        uuid_ok = dash ? c == '-'
                       : ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
                          (c >= 'A' && c <= 'F'));
      }
      if (!uuid_ok) {
        irc_printf(state, "PRIVMSG %s :Error: '%s' is not a bot UUID.\r\n",
                   nick, arg2);
        return;
      }
      if (!crypto_pubkey_b64_decode(arg3, nb.pub)) {
        irc_printf(state, "PRIVMSG %s :Error: pubkey must be the bot's "
                          "88-char public key (Pubkey line of its "
                          "'status').\r\n", nick);
        return;
      }
      if (strcmp(arg2, state->bot_uuid) == 0) {
        irc_printf(state, "PRIVMSG %s :Error: that is this bot.\r\n", nick);
        return;
      }
      for (int i = 0; i < state->trusted_bot_count; i++) {
        if (strcasecmp(state->trusted_bots[i].mask, arg1) == 0 ||
            strcasecmp(state->trusted_bots[i].uuid, arg2) == 0) {
          irc_printf(
              state,
              "PRIVMSG %s :Error: Trusted bot '%s' already exists (same mask "
              "or UUID). Remove it with -bot first.\r\n",
              nick, arg1);
          return;
        }
      }
      if (state->trusted_bot_count >= MAX_TRUSTED_BOTS) {
        irc_printf(state, "PRIVMSG %s :Error: trusted bot list is full.\r\n",
                   nick);
        return;
      }
      usnprintf(nb.mask, sizeof(nb.mask), "%s", arg1);
      usnprintf(nb.uuid, sizeof(nb.uuid), "%s", arg2);
      nb.has_pub = true;
      nb.ts = time(NULL);
      state->trusted_bots[state->trusted_bot_count++] = nb;
      config_write_with_state_pass(state);
      char fp[KEY_FP_LEN + 1];
      crypto_key_fingerprint(nb.pub, fp);
      irc_printf(state, "PRIVMSG %s :Added trusted bot: %s (key %s)\r\n", nick,
                 arg1, fp);
    } else if (strcasecmp(command, "-bot") == 0) {
      if (state->hub_count > 0) {
        irc_printf(state,
                   "PRIVMSG %s :Error: Bot management disabled when hub is configured. "
                   "Bot additions/deletions must be performed on the hub.\r\n",
                   nick);
        return;
      }
      if (!arg1) {
        irc_printf(state,
                   "PRIVMSG %s :Syntax: -bot <nick*!*user@hostmask.com>\r\n",
                   nick);
        return;
      }
      int found_index = -1;
      for (int i = 0; i < state->trusted_bot_count; i++) {
        if (strcasecmp(state->trusted_bots[i].mask, arg1) == 0) {
          found_index = i;
          break;
        }
      }
      if (found_index != -1) {
        memmove(&state->trusted_bots[found_index],
                &state->trusted_bots[found_index + 1],
                (size_t)(state->trusted_bot_count - found_index - 1) *
                    sizeof(trusted_bot_t));
        state->trusted_bot_count--;
        memset(&state->trusted_bots[state->trusted_bot_count], 0,
               sizeof(trusted_bot_t));
        config_write_with_state_pass(state);
        irc_printf(state, "PRIVMSG %s :Removed trusted bot: %s\r\n", nick,
                   arg1);
      } else {
        irc_printf(state, "PRIVMSG %s :Error: no trusted bot with mask '%s' "
                          "(see 'status').\r\n", nick, arg1);
      }
    } else if (strcasecmp(command, "status") == 0) {
#define ST_SEP  "+----------------------------------------------------------------------------"
#define ST_FOOT "`----------------------------------------------------------------------------"
#define ST_LINE "| "
      /* Uptime — bot process lifetime, independent of any connection */
      char uptime_str[64];
      if (state->bot_start_time > 0)
        status_fmt_elapsed(uptime_str, sizeof(uptime_str), state->bot_start_time);
      else
        usnprintf(uptime_str, sizeof(uptime_str), "N/A");

      /* Network string — include port after hostname */
      char srv_buf[300] = "N/A";
      if (state->actual_server_name[0] != '\0') {
        int srv_port = 0;
        if (state->current_server_index > 0) {
          const char *sl = state->server_list[state->current_server_index - 1];
          const char *colon = sl ? strrchr(sl, ':') : NULL;
          if (colon) srv_port = atoi(colon + 1);
        }
        if (srv_port > 0)
          usnprintf(srv_buf, sizeof(srv_buf), "%s:%d", state->actual_server_name, srv_port);
        else
          usnprintf(srv_buf, sizeof(srv_buf), "%s", state->actual_server_name);
      } else if (state->current_server_index > 0 &&
                 state->server_list[state->current_server_index - 1]) {
        usnprintf(srv_buf, sizeof(srv_buf), "%s",
                 state->server_list[state->current_server_index - 1]);
      }
      const char *srv = srv_buf;
      /* Connected time on the Network line tracks the IRC link only */
      char conn_buf[80];
      if (state->status & S_CONNECTED) {
        if (state->connection_time > 0) {
          char irc_up_str[64];
          status_fmt_elapsed(irc_up_str, sizeof(irc_up_str), state->connection_time);
          usnprintf(conn_buf, sizeof(conn_buf), "CONNECTED %s", irc_up_str);
        } else {
          usnprintf(conn_buf, sizeof(conn_buf), "CONNECTED");
        }
      } else {
        usnprintf(conn_buf, sizeof(conn_buf), "DISCONNECTED");
      }
      const char *conn_str = conn_buf;

      /* Count active admins and opers */
      int admin_count = 0, oper_count = 0;
      for (int i = 0; i < state->user_record_count; i++) {
        if (!state->user_records[i].is_active) continue;
        if (state->user_records[i].type == 'a') admin_count++;
        else if (state->user_records[i].type == 'o') oper_count++;
      }


      irc_printf(state, "PRIVMSG %s :| ircbot %s status\r\n", nick, BOT_VERSION);
      irc_printf(state, "PRIVMSG %s :%s\r\n", nick, ST_SEP);
      irc_printf(state, "PRIVMSG %s :| Identity : %s (Target: %s) | UUID: %s\r\n",
                 nick, state->current_nick, state->target_nick,
                 state->bot_uuid[0] ? state->bot_uuid : "none");
      if (state->self_pub_set) {
        char *spb = base64_encode(state->self_pub, HUB_KEY_RAW_LEN);
        char sfp[KEY_FP_LEN + 1];
        crypto_key_fingerprint(state->self_pub, sfp);
        irc_printf(state, "PRIVMSG %s :| Pubkey   : %s (fp %s)\r\n", nick,
                   spb ? spb : "?", sfp);
        free(spb);
      } else {
        irc_printf(state, "PRIVMSG %s :| Pubkey   : NONE (re-run -setup)\r\n",
                   nick);
      }
      irc_printf(state, "PRIVMSG %s :| Uptime   : %s\r\n", nick, uptime_str);
      char tls_str[160];
      {
        /* the setting of the server it is on, then what the link really is */
        slot_tls_t cur;
        int ci = state->irc_server_idx;
        const char *cs = ci >= 0 && ci < state->server_count ? state->server_list[ci] : NULL;
        char ch[256] = "";
        int cp = 6667;
        if (cs) {
          const char *cc = strrchr(cs, ':');
          usnprintf(ch, sizeof(ch), "%.*s", cc ? (int)(cc - cs) : (int)strlen(cs), cs);
          if (cc && cc[1]) cp = atoi(cc + 1);
        }
        pool_slot_tls(state, ci, ch, cp, &cur);
        const char *setting = cs ? pool_slot_tls_word(&cur) : "?";
        if (!state->is_ssl)
          usnprintf(tls_str, sizeof(tls_str), "NO, tls %s", setting);
        else if (state->irc_tls_verified)
          usnprintf(tls_str, sizeof(tls_str), "YES (verified), tls %s", setting);
        else
          usnprintf(tls_str, sizeof(tls_str), "YES (UNVERIFIED: %s), tls %s", state->irc_tls_why,
                    setting);
      }
      irc_printf(state, "PRIVMSG %s :| Network  : %s (%s, TLS: %s)\r\n",
                 nick, srv, conn_str, tls_str);

      /* Servers section — only shown when multiple servers configured */
      if (state->server_count > 1) {
        irc_printf(state, "PRIVMSG %s :+-[ Servers ]---------------------------------------------------------------\r\n", nick);
        /* Wrapped at 68 columns; the separator and the entry are one unit, so a
         * line never ends in ", " and never runs past the IRC line limit
         * (review 2026-12-13 CM-10). */
        char srv_line[260] = ""; int soff = 0;
        for (int i = 0; i < state->server_count; i++) {
          const char *s = state->server_list[i];
          if (!s) continue;
          bool is_cur = (state->current_server_index > 0 &&
                         i == state->current_server_index - 1 &&
                         (state->status & S_CONNECTED));
          char held[64], entry[200];
          irc_server_block_desc(state, i, held, sizeof(held));
          usnprintf(entry, sizeof(entry), "%s%s%s%s%s", is_cur ? "*" : " ", s,
                   held[0] ? " (" : "", held, held[0] ? ")" : "");
          int elen = (int)strlen(entry);
          if (soff > 0 && soff + 2 + elen > 68) {
            irc_printf(state, "PRIVMSG %s :| %s,\r\n", nick, srv_line);
            soff = 0; srv_line[0] = '\0';
          }
          if (soff > 0) { srv_line[soff++] = ','; srv_line[soff++] = ' '; }
          if (soff + elen < (int)sizeof(srv_line) - 1) {
            memcpy(srv_line + soff, entry, (size_t)elen);
            soff += elen; srv_line[soff] = '\0';
          }
        }
        if (soff > 0) irc_printf(state, "PRIVMSG %s :| %s\r\n", nick, srv_line);
      }

      /* Channels section — collect IN and OUT into comma-wrapped lines */
      irc_printf(state, "PRIVMSG %s :+-[ Channels ]---------------------------------------------------------------\r\n", nick);
      {
        /* Build IN channel list */
        char in_buf[800] = "", out_buf[400] = "";
        int in_off = 0, out_off = 0, in_cut = 0, out_cut = 0; /* entries that did not fit (BB-4) */
        for (chan_t *c = state->chanlist; c; c = c->next) {
          if (!c->is_managed) continue;
          char entry[128];
          if (c->status == C_IN) {
            usnprintf(entry, sizeof(entry), "%s%s",
                     c->i_am_opped ? "@" : "", c->name);
            int elen = (int)strlen(entry);
            if (in_off > 0 && in_off + 2 + elen < (int)sizeof(in_buf) - 1) {
              in_buf[in_off++] = ','; in_buf[in_off++] = ' ';
            }
            if (in_off + elen < (int)sizeof(in_buf) - 1) {
              memcpy(in_buf + in_off, entry, (size_t)elen);
              in_off += elen; in_buf[in_off] = '\0';
            } else {
              in_cut++;
            }
          } else {
            int elen = (int)strlen(c->name);
            if (out_off > 0 && out_off + 2 + elen < (int)sizeof(out_buf) - 1) {
              out_buf[out_off++] = ','; out_buf[out_off++] = ' ';
            }
            if (out_off + elen < (int)sizeof(out_buf) - 1) {
              memcpy(out_buf + out_off, c->name, (size_t)elen);
              out_off += elen; out_buf[out_off] = '\0';
            } else {
              out_cut++;
            }
          }
        }
        /* Word-wrap and send IN line(s): prefix "| (IN)  " = 8 chars, content 68 */
        if (in_buf[0]) {
          const char *pfx1 = "| (IN)  ", *pfx2 = "|        ";
          int cw = 68;
          char *p = in_buf; int first = 1;
          while (*p) {
            char seg[80]; int n = 0;
            while (*p && n < cw) seg[n++] = *p++;
            /* back up to last comma+space if not at end */
            if (*p) {
              int back = n;
              while (back > 0 && !(seg[back-1] == ' ' && back > 1 && seg[back-2] == ','))
                back--;
              if (back > 0) { p -= (n - back); n = back; }
            }
            seg[n] = '\0';
            irc_printf(state, "PRIVMSG %s :%s%s\r\n", nick, first ? pfx1 : pfx2, seg);
            first = 0;
          }
        } else {
          irc_printf(state, "PRIVMSG %s :| (IN)  (none)\r\n", nick);
        }
        if (out_buf[0])
          irc_printf(state, "PRIVMSG %s :| (OUT) %s\r\n", nick, out_buf);
        /* a cut list never passes for a whole one (BB-4) */
        if (in_cut + out_cut > 0)
          irc_printf(state, "PRIVMSG %s :| (+%d more channels not shown)\r\n",
                     nick, in_cut + out_cut);
      }

      /* Access Control — counts only */
      irc_printf(state, "PRIVMSG %s :+-[ Access Control ]---------------------------------------------------------\r\n", nick);
      irc_printf(state, "PRIVMSG %s :| Admins : %-4d  Ops: %d\r\n",
                 nick, admin_count, oper_count);

      /* Hub Config or standalone Bots section */
#define HUB_TRUST_MAX 100
#define BOTS_PFX1 "| Bots   : "
#define BOTS_PFX2 "|          "
#define BOTS_CW   66
      if (state->hub_count > 0) {
        /* Hub is configured — show full Hub Config */
        irc_printf(state, "PRIVMSG %s :+-[ Hub Config ]-------------------------------------------------------------\r\n", nick);
        if (state->hub_connected && state->current_hub[0]) {
          if (state->hub_connect_time > 0 && state->hub_authenticated) {
            char hub_up_str[64];
            status_fmt_elapsed(hub_up_str, sizeof(hub_up_str),
                               state->hub_connect_time);
            irc_printf(state, "PRIVMSG %s :| Hub    : %s (CONNECTED %s)\r\n",
                       nick, state->current_hub, hub_up_str);
          } else {
            irc_printf(state, "PRIVMSG %s :| Hub    : %s (CONNECTED)\r\n",
                       nick, state->current_hub);
          }
        } else {
          irc_printf(state, "PRIVMSG %s :| Hub    : DISCONNECTED\r\n", nick);
        }
        /* Configured hubs */
        {
          char hubs_line[300] = ""; int hoff = 0, hcut = 0;
          for (int i = 0; i < state->hub_count; i++) {
            int hlen = (int)strlen(state->hubs[i].addr);
            if (hoff + (hoff ? 2 : 0) + hlen < (int)sizeof(hubs_line) - 1) {
              if (hoff) { hubs_line[hoff++] = ','; hubs_line[hoff++] = ' '; }
              memcpy(hubs_line + hoff, state->hubs[i].addr, (size_t)hlen);
              hoff += hlen; hubs_line[hoff] = '\0';
            } else {
              hcut++;
            }
          }
          irc_printf(state, "PRIVMSG %s :| Hubs   : %s\r\n", nick, hubs_line);
          if (hcut > 0) /* BB-4 */
            irc_printf(state, "PRIVMSG %s :| (+%d more hubs not shown)\r\n", nick, hcut);
        }
        /* Bots — word-wrap, truncate after 100 */
        if (state->trusted_bot_count > 0) {
          char trust_line[512] = ""; int toff = 0;
          int first = 1, shown = 0;
          for (int i = 0; i < state->trusted_bot_count && shown < HUB_TRUST_MAX; i++, shown++) {
            char tname[MAX_NICK];
            auth_trusted_bot_nick(&state->trusted_bots[i], tname);
            int tlen = (int)strlen(tname);
            int need = toff ? tlen + 2 : tlen;
            if (toff && toff + need > BOTS_CW) {
              irc_printf(state, "PRIVMSG %s :%s%s\r\n", nick, first ? BOTS_PFX1 : BOTS_PFX2, trust_line);
              first = 0; toff = 0; trust_line[0] = '\0';
            }
            if (toff) { trust_line[toff++] = ','; trust_line[toff++] = ' '; }
            memcpy(trust_line + toff, tname, (size_t)tlen);
            toff += tlen; trust_line[toff] = '\0';
          }
          if (toff)
            irc_printf(state, "PRIVMSG %s :%s%s\r\n", nick, first ? BOTS_PFX1 : BOTS_PFX2, trust_line);
          if (state->trusted_bot_count > HUB_TRUST_MAX)
            irc_printf(state, "PRIVMSG %s :|          ...and %d more\r\n", nick,
                       state->trusted_bot_count - HUB_TRUST_MAX);
        } else {
          irc_printf(state, "PRIVMSG %s :| Bots   : (none)\r\n", nick);
        }
        irc_printf(state, "PRIVMSG %s :%s\r\n", nick, ST_FOOT);
      } else if (state->trusted_bot_count > 0) {
        /* No hub — standalone bot-to-bot mode, show Bots section only */
        irc_printf(state, "PRIVMSG %s :+-[ Bots ]-------------------------------------------------------------------\r\n", nick);
        char trust_line[512] = ""; int toff = 0;
        int first = 1, shown = 0;
        for (int i = 0; i < state->trusted_bot_count && shown < HUB_TRUST_MAX; i++, shown++) {
          char tname[MAX_NICK];
          auth_trusted_bot_nick(&state->trusted_bots[i], tname);
          int tlen = (int)strlen(tname);
          int need = toff ? tlen + 2 : tlen;
          if (toff && toff + need > BOTS_CW) {
            irc_printf(state, "PRIVMSG %s :%s%s\r\n", nick, first ? BOTS_PFX1 : BOTS_PFX2, trust_line);
            first = 0; toff = 0; trust_line[0] = '\0';
          }
          if (toff) { trust_line[toff++] = ','; trust_line[toff++] = ' '; }
          memcpy(trust_line + toff, tname, (size_t)tlen);
          toff += tlen; trust_line[toff] = '\0';
        }
        if (toff)
          irc_printf(state, "PRIVMSG %s :%s%s\r\n", nick, first ? BOTS_PFX1 : BOTS_PFX2, trust_line);
        if (state->trusted_bot_count > HUB_TRUST_MAX)
          irc_printf(state, "PRIVMSG %s :|          ...and %d more\r\n", nick,
                     state->trusted_bot_count - HUB_TRUST_MAX);
        irc_printf(state, "PRIVMSG %s :%s\r\n", nick, ST_FOOT);
      } else {
        /* No hub, no bots — just close the box */
        irc_printf(state, "PRIVMSG %s :%s\r\n", nick, ST_FOOT);
      }
#undef HUB_TRUST_MAX
#undef BOTS_PFX1
#undef BOTS_PFX2
#undef BOTS_CW
#undef ST_SEP
#undef ST_FOOT
#undef ST_LINE
    } else if (strcasecmp(command, "givenick") == 0) {
      irc_printf(state,
                 "PRIVMSG %s :You have about %d seconds to retrieve.\r\n", nick,
                 NICK_TAKE_TIME);
      irc_generate_new_nick(state);
      state->nick_release_time = time(NULL);
    } else if (strcasecmp(command, "chnick") == 0) {
      if (!arg1 || !arg2) {
        irc_printf(state, "PRIVMSG %s :Syntax: chnick <oldnick> <newnick>\r\n", nick);
        return;
      }
      bool renaming_user = user_by_name(state, arg1) &&
                           irc_casecmp(state->target_nick, arg1) != 0;
      if (renaming_user && !valid_new_user_name(state, arg2)) {
        irc_printf(state, "PRIVMSG %s :Error: invalid user name.\r\n", nick);
        return;
      }
      if (!renaming_user && !is_valid_bot_nick(arg2)) {
          irc_printf(state,
              "PRIVMSG %s :Error: New nick too long (max %d chars).\r\n",
              nick, MAX_NICK - 1);
        return;
      }
      /* Uniqueness check: newnick must not already exist in any type */
      for (int i = 0; i < state->user_record_count; i++) {
        if (state->user_records[i].is_active &&
            strcasecmp(state->user_records[i].name, arg2) == 0) {
          irc_printf(state, "PRIVMSG %s :Error: Name '%s' already in use.\r\n",
                     nick, arg2);
          return;
        }
      }
      if (irc_casecmp(state->target_nick, arg2) == 0) {
        irc_printf(state, "PRIVMSG %s :Error: Name '%s' already in use by this bot.\r\n",
                   nick, arg2);
        return;
      }
      for (int i = 0; i < state->trusted_bot_count; i++) {
        char bnick[MAX_NICK];
        auth_trusted_bot_nick(&state->trusted_bots[i], bnick);
        if (irc_casecmp(bnick, arg2) == 0) {
          irc_printf(state, "PRIVMSG %s :Error: Name '%s' already in use by a bot.\r\n",
                     nick, arg2);
          return;
        }
      }
      /* A bot's new name is its IRC nick, so it must be one the ircd takes;
       * admin/oper names are account names and keep the rule above. */
      bool cn_found = false;
      /* Case 1: this bot's own target nick */
      if (irc_casecmp(state->target_nick, arg1) == 0) {
        if (!is_rfc_nick(arg2)) {
          say_bad_rfc_nick(state, nick, arg2);
          return;
        }
        usnprintf(state->target_nick, MAX_NICK, "%s", arg2);
        state->current_nick_ts = time(NULL);
        config_write_with_state_pass(state);
        hub_client_push_delta(state, "n", arg2, state->current_nick_ts);
        irc_printf(state, "PRIVMSG %s :This bot's nick changed to '%s' and saved.\r\n",
                   nick, arg2);
        cn_found = true;
      }
      /* Case 2: admin or oper */
      if (!cn_found) {
        for (int i = 0; i < state->user_record_count; i++) {
          user_record_t *u = &state->user_records[i];
          if (u->is_active && strcasecmp(u->name, arg1) == 0) {
            if (is_opt_set(state, OPT_HUB_ONLY_MUTATIONS)) {
              irc_printf(state,
                         "PRIVMSG %s :Error: renaming a user is disabled - network is in "
                         "hub-only-mutation mode (opt 'h'). Use the hub console.\r\n",
                         nick);
              return;
            }
            usnprintf(u->name, sizeof(u->name), "%s", arg2);
            u->timestamp = lww_next_ts(u->timestamp);
            config_write_with_state_pass(state);
            hub_client_push_admin_delta(state);
            irc_printf(state, "PRIVMSG %s :User '%s' renamed to '%s'.\r\n",
                       nick, arg1, arg2);
            cn_found = true;
            break;
          }
        }
      }
      /* Case 3: trusted bot */
      if (!cn_found) {
        for (int i = 0; i < state->trusted_bot_count; i++) {
          trusted_bot_t *tb = &state->trusted_bots[i];
          char bnick[MAX_NICK];
          auth_trusted_bot_nick(tb, bnick);
          if (irc_casecmp(bnick, arg1) != 0) continue;
          if (!is_rfc_nick(arg2)) {
            say_bad_rfc_nick(state, nick, arg2);
            return;
          }
          /* Replace the nick part of the mask (up to '!') */
          char newmask[MAX_MASK_LEN] = "";
          const char *bang = strchr(tb->mask, '!');
          int nm = bang ? usnprintf(newmask, sizeof(newmask), "%s%s", arg2, bang)
                        : usnprintf(newmask, sizeof(newmask), "%s", arg2);
          char esc_nm[MAX_MASK_LEN]; /* escaped length, as the loader reads it (RCG-1) */
          if (nm < 0 || nm >= (int)sizeof(newmask) ||
              !field_escape(newmask, esc_nm, sizeof(esc_nm))) {
            irc_printf(state, "PRIVMSG %s :Error: resulting mask too long.\r\n",
                       nick);
            return;
          }
          /* Notify first: the sealed SETNICK is addressed by the bot's
           * current (old) nick, which the lookup reads from this entry. */
          bot_comms_send_command(state, arg1, "SETNICK %s", arg2);
          usnprintf(tb->mask, sizeof(tb->mask), "%s", newmask);
          tb->ts = time(NULL);
          config_write_with_state_pass(state);
          irc_printf(state, "PRIVMSG %s :Bot '%s' renamed to '%s' and notified.\r\n",
                     nick, arg1, arg2);
          cn_found = true;
          break;
        }
      }
      if (!cn_found)
        irc_printf(state, "PRIVMSG %s :Error: No bot/admin/oper named '%s' found.\r\n",
                   nick, arg1);
    } else if (strcasecmp(command, "setlog") == 0) {
      if (!arg1) {
        irc_printf(state,
                   "PRIVMSG %s :Syntax: setlog <loglevel> [maxbytes] :: "
                   "LOGLEVELS: 0=NONE,15=INFO,63=DEBUG :: log file is %ld "
                   "bytes max\r\n",
                   nick, state->log_max_size);
        return;
      }
      /* Digits only, and short enough that neither strtol can overflow: the
       * level is a 6-bit mask, the size at most BOT_LOG_SIZE_MAX. */
      bool is_valid_int = arg1[0] != '\0' && strlen(arg1) <= 2;
      for (int i = 0; is_valid_int && arg1[i] != '\0'; i++)
        if (!isdigit((unsigned char)arg1[i])) is_valid_int = false;
      bool size_ok = !arg2 || (arg2[0] != '\0' && strlen(arg2) <= 10);
      for (int i = 0; size_ok && arg2 && arg2[i] != '\0'; i++)
        if (!isdigit((unsigned char)arg2[i])) size_ok = false;
      long new_size = arg2 ? strtol(arg2, NULL, 10) : state->log_max_size;
      if (!is_valid_int || atoi(arg1) > LOG_LEVEL_MAX) {
        irc_printf(state,
                   "PRIVMSG %s :Invalid log level. Give a mask from 0 to "
                   "%d.\r\n",
                   nick, LOG_LEVEL_MAX);
      } else if (!size_ok || new_size < BOT_LOG_SIZE_MIN ||
                 new_size > BOT_LOG_SIZE_MAX) {
        irc_printf(state,
                   "PRIVMSG %s :Invalid log size. Give bytes from %ld to "
                   "%ld.\r\n",
                   nick, BOT_LOG_SIZE_MIN, BOT_LOG_SIZE_MAX);
      } else {
        int new_level = atoi(arg1);
        state->log_type = (log_type_t)new_level;
        state->log_max_size = new_size;
        irc_printf(state,
                   "PRIVMSG %s :Log level set to %d, log file %ld bytes max."
                   "\r\n",
                   nick, new_level, new_size);
        config_write_with_state_pass(state);
      }
    } else if (strcasecmp(command, "getlog") == 0) {
      if (!arg1) {
        irc_printf(
            state,
            "PRIVMSG %s :Syntax: getlog <level> [lines]. Levels are 'msg' "
            "'ctcp' 'info' 'cmd' 'raw' 'debug'. Default: %d. Max: %d.\r\n",
            nick, DEFAULT_LOG_LINES, MAX_LOG_LINES);
        return;
      }
      int buffer_index = -1;
      if (strcasecmp(arg1, "msg") == 0)
        buffer_index = 0;
      else if (strcasecmp(arg1, "ctcp") == 0)
        buffer_index = 1;
      else if (strcasecmp(arg1, "info") == 0)
        buffer_index = 2;
      else if (strcasecmp(arg1, "cmd") == 0)
        buffer_index = 3;
      else if (strcasecmp(arg1, "raw") == 0)
        buffer_index = 4;
      else if (strcasecmp(arg1, "debug") == 0)
        buffer_index = 5;

      if (buffer_index == -1) {
        irc_printf(state, "PRIVMSG %s :Error: Unknown log level '%s'.\r\n",
                   nick, arg1);
        return;
      }

      int lines_to_show = DEFAULT_LOG_LINES;
      if (arg2) {
        lines_to_show = atoi(arg2);
        if (lines_to_show <= 0)
          lines_to_show = DEFAULT_LOG_LINES;
        if (lines_to_show > MAX_LOG_LINES) {
          irc_printf(state, "PRIVMSG %s :Warning: Line count capped at %d.\r\n",
                     nick, MAX_LOG_LINES);
          lines_to_show = MAX_LOG_LINES;
        }
      }

      log_entry_t *matches[LOG_BUFFER_LINES];
      int matches_found = 0;
      log_buffer_t *log_buf_ptr = &state->in_memory_logs[buffer_index];

      for (int i = 0; i < LOG_BUFFER_LINES; i++) {
        int idx = (log_buf_ptr->log_idx + i) % LOG_BUFFER_LINES;
        log_entry_t *entry = &log_buf_ptr->entries[idx];
        if (entry->line[0] != '\0')
          matches[matches_found++] = entry;
      }

      int lines_to_print =
          (matches_found < lines_to_show) ? matches_found : lines_to_show;
      int start_index = matches_found - lines_to_print;
      irc_printf(state,
                 "PRIVMSG %s :--- Start of Log (%s) - Showing last %d of %d "
                 "lines --- \r\n",
                 nick, arg1, lines_to_print, matches_found);

      for (int i = matches_found - 1; i >= start_index; i--) {
        irc_printf(state, "PRIVMSG %s :%s\r\n", nick, matches[i]->line);
      }
      irc_printf(state, "PRIVMSG %s :--- End of Log (%s) --- \r\n", nick, arg1);
    } else if (strcasecmp(command, "admins") == 0) {
      activity_run(state, nick, ACTQ_ADMINS, NULL);
    } else if (strcasecmp(command, "opers") == 0) {
      activity_run(state, nick, ACTQ_OPERS, NULL);
    } else if (strcasecmp(command, "match") == 0) {
      if (!arg1) {
        irc_printf(state, "PRIVMSG %s :Syntax: match <name|*>\r\n", nick);
        return;
      }
      activity_run(state, nick, ACTQ_MATCH, arg1);
    } else if (strcasecmp(command, "+admin") == 0 ||
               strcasecmp(command, "+oper") == 0) {
      /* +admin|+oper <name> <pubkey> <nick!user@host>.  The user makes their
       * own keypair and hands over only the public half, so nothing secret
       * travels and the bot never mints or delivers a key. */
      const bool add_admin = (strcasecmp(command, "+admin") == 0);
      const char *what = add_admin ? "+admin" : "+oper";
      /* the 4th word (user_flags plan U4/U5): an admin's flags, an oper's
       * channels -- required, no default */
      /* room for 16 whole channel names: the argument line is under 1025 bytes, so
       * a list is never cut in the middle of a name (BB-5) */
      char acc[16 * MAX_CHAN + 16];
      nth_word(argline, 3, acc, sizeof(acc));
      if (!arg1 || !arg2 || !arg3 || !acc[0]) {
        irc_printf(state,
                   "PRIVMSG %s :Syntax: %s <name> <pubkey> <nick!user@host> %s - "
                   "<pubkey> is the user's 88-char public key. Ask them for "
                   "it; 'help %s' shows how they make one.\r\n",
                   nick, what, add_admin ? "<+a|flags>" : "<*|#chan,#chan>", what);
        irc_printf(state, "PRIVMSG %s :  %s\r\n", nick,
                   add_admin ? "flags: +a = full admin, or letters of what they may change: "
                               "b bots, c channels, h hub, o opers, u upgrades (e.g. +chu)"
                             : "channels: * = every channel, or #a,#b (they may op, invite, "
                               "unban, key there)");
        return;
      }
      char flags[USER_FLAGS_MAX + 1] = "";
      char chans[16][MAX_CHAN];
      int nchans = 0;
      if (add_admin) {
        if (!access_flags_edit("", acc, flags, sizeof(flags)) || !flags[0]) {
          irc_printf(state, "PRIVMSG %s :Error: flags are +a (full admin) or letters from "
                            "bchosu (e.g. +chu).\r\n", nick);
          return;
        }
      } else {
        char work[sizeof(acc)];
        usnprintf(work, sizeof(work), "%s", acc);
        char *save = NULL;
        bool bad = false;
        for (char *t = strtok_r(work, ",", &save); t && !bad; t = strtok_r(NULL, ",", &save)) {
          bool dup = false;
          for (int k = 0; k < nchans; k++) dup |= irc_casecmp(chans[k], t) == 0;
          if (dup) continue;
          if (!access_chan_name_ok(t) || nchans >= 16) bad = true;
          else usnprintf(chans[nchans++], MAX_CHAN, "%s", t);
        }
        bool star = false;
        for (int k = 0; k < nchans; k++) star |= strcmp(chans[k], "*") == 0;
        if (bad || !nchans || (star && nchans > 1)) {
          irc_printf(state, "PRIVMSG %s :Error: channels are * (every channel) or up to 16 "
                            "of #a,#b.\r\n", nick);
          return;
        }
      }
      if (strlen(arg1) > 63) {
        irc_printf(state, "PRIVMSG %s :Error: name too long (max 63).\r\n", nick);
        return;
      }
      if (!valid_new_user_name(state, arg1)) {
        irc_printf(state, "PRIVMSG %s :Error: invalid user name.\r\n", nick);
        return;
      }
      bool name_clash = irc_casecmp(state->target_nick, arg1) == 0;
      for (int i = 0; i < state->trusted_bot_count && !name_clash; i++) {
        char bnick[MAX_NICK];
        auth_trusted_bot_nick(&state->trusted_bots[i], bnick);
        name_clash = irc_casecmp(bnick, arg1) == 0;
      }
      if (name_clash) {
        irc_printf(state, "PRIVMSG %s :Error: name '%s' is a bot's nick.\r\n", nick, arg1);
        return;
      }
      char esc_chk[MAX_MASK_LEN]; /* escaped length, as the loader reads it (RCG-4) */
      if (!strchr(arg3, '!') || !strchr(arg3, '@') ||
          !field_escape(arg3, esc_chk, sizeof(esc_chk))) {
        irc_printf(state, "PRIVMSG %s :Error: mask must be nick!user@host "
                          "(max %d chars)\r\n", nick, MAX_MASK_LEN - 1);
        return;
      }
      for (int i = 0; i < state->user_record_count; i++) {
        if (state->user_records[i].is_active &&
            strcasecmp(state->user_records[i].name, arg1) == 0) {
          irc_printf(state, "PRIVMSG %s :Error: name '%s' already exists.\r\n",
                     nick, arg1);
          return;
        }
      }
      if (!user_key_arg_ok(state, nick, arg2, NULL, what)) return;
      if (state->user_record_count >= MAX_USER_RECORDS) {
        irc_printf(state, "PRIVMSG %s :Error: user record table full.\r\n", nick);
        return;
      }
      if (state->mask_record_count >= MAX_USER_MASKS) {
        irc_printf(state, "PRIVMSG %s :Error: mask table full.\r\n", nick);
        return;
      }
      if ((add_admin && state->uflag_record_count >= MAX_USER_FLAGS) ||
          (!add_admin && !oper_bindings_fit(state->uchan_record_count, nchans, chans[0]))) {
        irc_printf(state, "PRIVMSG %s :Error: flag / channel table full.\r\n", nick);
        return;
      }
      /* Generate UUID using random bytes */
      unsigned char rnd[16];
      if (RAND_bytes(rnd, sizeof(rnd)) != 1) {
        irc_printf(state, "PRIVMSG %s :Error: RNG failure.\r\n", nick);
        return;
      }
      rnd[6]=(unsigned char)((rnd[6]&0x0f)|0x40); rnd[8]=(unsigned char)((rnd[8]&0x3f)|0x80);
      char new_uuid[37];
      usnprintf(new_uuid, sizeof(new_uuid),
               "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
               rnd[0],rnd[1],rnd[2],rnd[3],rnd[4],rnd[5],rnd[6],rnd[7],
               rnd[8],rnd[9],rnd[10],rnd[11],rnd[12],rnd[13],rnd[14],rnd[15]);
      time_t now = time(NULL);
      user_record_t *u = &state->user_records[state->user_record_count++];
      memset(u, 0, sizeof(*u));
      usnprintf(u->uuid, sizeof(u->uuid), "%s", new_uuid);
      usnprintf(u->name, sizeof(u->name), "%s", arg1);
      usnprintf(u->pubkey_b64, sizeof(u->pubkey_b64), "%s", arg2);
      u->has_pubkey = true;
      u->type = add_admin ? 'a' : 'o';
      u->is_active = true; u->timestamp = now;
      mask_record_t *m = &state->mask_records[state->mask_record_count++];
      memset(m, 0, sizeof(*m));
      usnprintf(m->uuid, sizeof(m->uuid), "%s", new_uuid);
      usnprintf(m->mask, sizeof(m->mask), "%s", arg3);
      m->is_active = true; m->timestamp = now;
      /* flags / bindings at the user's own stamp; a channel-bound oper also
       * gets its "*" del (access_migrate must never make it global) */
      if (add_admin) {
        access_uflag_put(state, new_uuid, flags, now);
      } else {
        for (int k = 0; k < nchans; k++) access_uchan_put(state, new_uuid, chans[k], true, now);
        if (strcmp(chans[0], "*") != 0) access_uchan_put(state, new_uuid, "*", false, now);
      }
      config_write_with_state_pass(state);
      hub_client_push_admin_delta(state);
      char kfp[KEY_FP_LEN + 1];
      user_key_fp(u, kfp);
      char acc_shown[512];
      if (add_admin) usnprintf(acc_shown, sizeof(acc_shown), "flags +%s", flags);
      else access_user_chans(state, new_uuid, acc_shown, sizeof(acc_shown));
      irc_printf(state, "PRIVMSG %s :%s '%s' added with mask %s (key %s), %s%s\r\n",
                 nick, add_admin ? "Admin" : "Oper", arg1, arg3, kfp,
                 add_admin ? "" : "channels ", acc_shown);

    } else if (strcasecmp(command, "chattr") == 0) {
      /* chattr <name> <+x-y|letters>: an admin's flags (needs +a) */
      if (!arg1 || !arg2) {
        irc_printf(state, "PRIVMSG %s :Syntax: chattr <name> <+x-y|letters> - e.g. chattr "
                          "dana +b-u, chattr dana +a\r\n", nick);
        return;
      }
      user_record_t *t = user_by_name(state, arg1);
      if (!t || t->type != 'a') {
        irc_printf(state, "PRIVMSG %s :Error: no admin called '%s' (an oper has channels: "
                          "chanoper).\r\n", nick, arg1);
        return;
      }
      char old[USER_FLAGS_MAX + 1], nw[USER_FLAGS_MAX + 1];
      usnprintf(old, sizeof(old), "%s", access_user_flags(state, t->uuid));
      if (!access_flags_edit(old, arg2, nw, sizeof(nw)) || !nw[0]) {
        irc_printf(state, "PRIVMSG %s :Error: flags are +a (full admin) or letters from "
                          "bchosu; +x-y changes some.\r\n", nick);
        return;
      }
      if (!strchr(nw, 'a') && last_full_admin(state, t->uuid)) {
        irc_printf(state, "PRIVMSG %s :Error: '%s' is the last full admin (+a); make another "
                          "admin +a first.\r\n", nick, t->name);
        return;
      }
      if (strcmp(old, nw) == 0) {
        irc_printf(state, "PRIVMSG %s :%s already has +%s.\r\n", nick, t->name, nw);
        return;
      }
      if (!access_uflag_put(state, t->uuid, nw, access_next_ts(state, t->uuid))) {
        irc_printf(state, "PRIVMSG %s :Error: flag table full.\r\n", nick);
        return;
      }
      config_write_with_state_pass(state);
      hub_client_push_admin_delta(state);
      irc_printf(state, "PRIVMSG %s :%s: +%s -> +%s\r\n", nick, t->name, old[0] ? old : "", nw);

    } else if (strcasecmp(command, "chanoper") == 0) {
      /* chanoper add|del <#chan|*> <oper> (needs +o) */
      bool add = arg1 && strcasecmp(arg1, "add") == 0;
      if (!arg1 || !arg2 || !arg3 || (!add && strcasecmp(arg1, "del") != 0)) {
        irc_printf(state, "PRIVMSG %s :Syntax: chanoper add|del <#chan|*> <oper> - * = every "
                          "channel; add * drops the channels, add #c drops *, del * removes "
                          "all\r\n", nick);
        return;
      }
      user_record_t *t = user_by_name(state, arg3);
      if (!t || t->type != 'o') {
        irc_printf(state, "PRIVMSG %s :Error: no oper called '%s' (an admin has flags: "
                          "chattr).\r\n", nick, arg3);
        return;
      }
      if (!access_chan_name_ok(arg2)) {
        irc_printf(state, "PRIVMSG %s :Error: a channel is #name, or * for every channel.\r\n",
                   nick);
        return;
      }
      uchan_record_t *cur = access_uchan_find(state, t->uuid, arg2);
      bool live = cur && cur->is_active;
      bool any_live = access_user_chan_count(state, t->uuid, NULL) > 0;
      bool star = strcmp(arg2, "*") == 0;
      if (!add && (star ? !any_live : !live)) {
        irc_printf(state, "PRIVMSG %s :Error: %s has no %s.\r\n", nick, t->name,
                   star ? "channels" : arg2);
        return;
      }
      if (add && live && (star || !access_user_chan_ok(state, t->uuid, NULL))) {
        irc_printf(state, "PRIVMSG %s :%s already has %s.\r\n", nick, t->name, arg2);
        return;
      }
      if (access_chan_change(state, t->uuid, add, arg2) < 0) {
        irc_printf(state, "PRIVMSG %s :Error: channel binding table full.\r\n", nick);
        return;
      }
      config_write_with_state_pass(state);
      hub_client_push_admin_delta(state);
      char cl[512];
      access_user_chans(state, t->uuid, cl, sizeof(cl));
      irc_printf(state, "PRIVMSG %s :%s: channels now %s\r\n", nick, t->name,
                 !cl[0] ? "none (no channel access)" : strcmp(cl, "*") == 0 ? "* (every channel)"
                                                                         : cl);

    } else if (strcasecmp(command, "-admin") == 0) {
      if (!arg1) {
        irc_printf(state, "PRIVMSG %s :Syntax: -admin <name>\r\n", nick); return;
      }
      user_record_t *target = NULL;
      for (int i = 0; i < state->user_record_count; i++) {
        if (state->user_records[i].is_active && state->user_records[i].type=='a' &&
            strcasecmp(state->user_records[i].name, arg1) == 0) {
          target = &state->user_records[i]; break;
        }
      }
      if (!target) { irc_printf(state, "PRIVMSG %s :Error: admin '%s' not found.\r\n", nick, arg1); return; }
      if (last_full_admin(state, target->uuid)) {
        irc_printf(state, "PRIVMSG %s :Error: '%s' is the last full admin (+a); make another "
                          "admin +a first.\r\n", nick, arg1);
        return;
      }
      target->is_active = false;
      target->timestamp = lww_next_ts(target->timestamp);
      for (int i = 0; i < state->mask_record_count; i++)
        if (strcmp(state->mask_records[i].uuid, target->uuid) == 0) {
          state->mask_records[i].is_active = false;
          state->mask_records[i].timestamp =
              lww_next_ts(state->mask_records[i].timestamp);
        }
      config_write_with_state_pass(state);
      hub_client_push_admin_delta(state);
      irc_printf(state, "PRIVMSG %s :Admin '%s' and all their masks removed.\r\n", nick, arg1);

    } else if (strcasecmp(command, "-oper") == 0) {
      if (!arg1) {
        irc_printf(state, "PRIVMSG %s :Syntax: -oper <name>\r\n", nick); return;
      }
      user_record_t *target_o = NULL;
      for (int i = 0; i < state->user_record_count; i++) {
        if (state->user_records[i].is_active && state->user_records[i].type=='o' &&
            strcasecmp(state->user_records[i].name, arg1) == 0) {
          target_o = &state->user_records[i]; break;
        }
      }
      if (!target_o) { irc_printf(state, "PRIVMSG %s :Error: oper '%s' not found.\r\n", nick, arg1); return; }
      target_o->is_active = false;
      target_o->timestamp = lww_next_ts(target_o->timestamp);
      for (int i = 0; i < state->mask_record_count; i++)
        if (strcmp(state->mask_records[i].uuid, target_o->uuid) == 0) {
          state->mask_records[i].is_active = false;
          state->mask_records[i].timestamp =
              lww_next_ts(state->mask_records[i].timestamp);
        }
      config_write_with_state_pass(state);
      hub_client_push_admin_delta(state);
      irc_printf(state, "PRIVMSG %s :Oper '%s' and all their masks removed.\r\n", nick, arg1);

    } else if (strcasecmp(command, "+usermask") == 0) {
      /* +usermask <name> <mask> */
      if (!arg1 || !arg2) {
        irc_printf(state, "PRIVMSG %s :Syntax: +usermask <name> <nick!user@host>\r\n", nick); return;
      }
      char esc_chk[MAX_MASK_LEN]; /* escaped length, as the loader reads it (RCG-4) */
      if (!strchr(arg2,'!') || !strchr(arg2,'@') ||
          !field_escape(arg2, esc_chk, sizeof(esc_chk))) {
        irc_printf(state, "PRIVMSG %s :Error: mask must contain ! and @ (max %d chars)\r\n",
                   nick, MAX_MASK_LEN - 1);
        return;
      }
      user_record_t *tum = NULL;
      for (int i = 0; i < state->user_record_count; i++) {
        if (state->user_records[i].is_active &&
            strcasecmp(state->user_records[i].name, arg1) == 0) {
          tum = &state->user_records[i]; break;
        }
      }
      if (!tum) { irc_printf(state, "PRIVMSG %s :Error: user '%s' not found.\r\n", nick, arg1); return; }
      mask_record_t *old_m = NULL;   /* a tombstone for this exact mask */
      for (int i = 0; i < state->mask_record_count; i++) {
        if (strcmp(state->mask_records[i].uuid, tum->uuid) != 0 ||
            strcasecmp(state->mask_records[i].mask, arg2) != 0)
          continue;
        if (state->mask_records[i].is_active) {
          irc_printf(state, "PRIVMSG %s :Error: mask already exists.\r\n", nick); return;
        }
        old_m = &state->mask_records[i];
      }
      if (old_m) {
        /* Revive the tombstone past its stamp: a second record for the same
         * uuid+mask could tie with the remove and lose on the hub. */
        old_m->is_active = true;
        old_m->timestamp = lww_next_ts(old_m->timestamp);
        config_write_with_state_pass(state);
        hub_client_push_admin_delta(state);
        irc_printf(state, "PRIVMSG %s :Mask %s added to %s\r\n", nick, arg2, arg1);
        return;
      }
      if (state->mask_record_count >= MAX_USER_MASKS) {
        irc_printf(state, "PRIVMSG %s :Error: mask table full.\r\n", nick); return;
      }
      char tum_uuid[37]; usnprintf(tum_uuid, sizeof(tum_uuid), "%s", tum->uuid);
      mask_record_t *nm = &state->mask_records[state->mask_record_count++];
      memset(nm, 0, sizeof(*nm));
      usnprintf(nm->uuid, sizeof(nm->uuid), "%s", tum_uuid);
      usnprintf(nm->mask, sizeof(nm->mask), "%s", arg2);
      nm->is_active = true; nm->timestamp = time(NULL);
      config_write_with_state_pass(state);
      hub_client_push_admin_delta(state);
      irc_printf(state, "PRIVMSG %s :Mask %s added to %s\r\n", nick, arg2, arg1);

    } else if (strcasecmp(command, "-usermask") == 0) {
      /* -usermask <name> <mask> */
      if (!arg1 || !arg2) {
        irc_printf(state, "PRIVMSG %s :Syntax: -usermask <name> <mask>\r\n", nick); return;
      }
      user_record_t *dum = NULL;
      for (int i = 0; i < state->user_record_count; i++) {
        if (state->user_records[i].is_active &&
            strcasecmp(state->user_records[i].name, arg1) == 0) {
          dum = &state->user_records[i]; break;
        }
      }
      if (!dum) { irc_printf(state, "PRIVMSG %s :Error: user '%s' not found.\r\n", nick, arg1); return; }
      mask_record_t *fdm = NULL;
      for (int i = 0; i < state->mask_record_count; i++) {
        if (state->mask_records[i].is_active &&
            strcmp(state->mask_records[i].uuid, dum->uuid) == 0 &&
            strcasecmp(state->mask_records[i].mask, arg2) == 0) {
          fdm = &state->mask_records[i]; break;
        }
      }
      if (!fdm) { irc_printf(state, "PRIVMSG %s :Error: mask '%s' not found for %s.\r\n", nick, arg2, arg1); return; }
      fdm->is_active = false;
      fdm->timestamp = lww_next_ts(fdm->timestamp);
      config_write_with_state_pass(state);
      hub_client_push_admin_delta(state);
      irc_printf(state, "PRIVMSG %s :Mask %s removed from %s\r\n", nick, arg2, arg1);

    } else if (strcasecmp(command, "bots") == 0) {
      /* bots -- the mesh as this bot sees it: one table, each node's version,
       * uptime and IRC server beside its place in the tree.
       *
       * The tree is pushed by the hub (CMD_BOT_TREE) and cached; rendering is
       * instant and needs no round trip, which also means a reply can still be
       * sealed (~A2R wipes its context the moment dispatch returns, so a
       * deferred answer could not be).  With no hub -- or before the first
       * push -- fall back to the trusted-bot records for a flat listing. */
      if (arg1) {
        irc_printf(state, "PRIVMSG %s :Syntax: bots\r\n", nick);
        return;
      }

      const bool have_tree = (state->bot_tree_ts != 0 &&
                              state->bot_tree_count > 0);
      irc_printf(state,
                 "PRIVMSG %s :| ircbot %s bots  [ version,  uptime,  irc "
                 "server ]\r\n", nick, BOT_VERSION);
      irc_printf(state, "PRIVMSG %s :+----------------------------------------------------------------------------\r\n", nick);

      /* Two passes over the same rows: the first sizes the columns, the
       * second prints.  The hub tree is printed whole -- it is bounded by
       * MAX_BOT_TREE_ROWS, and a mesh cut at BOT_STATUS_MAX_LINES looked
       * complete while whole hubs were missing.  The trusted-bot fallback
       * keeps the list cap and says what it left out. */
      size_t name_col = BOTS_NAME_COL_MIN, ver_col = BOTS_VERSION_COL_MIN;
      size_t up_col = BOTS_UPTIME_COL_MIN;
      const int cap = reply_row_cap(state);
      int rows_omitted = 0;
      for (int pass = 0; pass < 2; pass++) {
        bool last_at[MAX_TREE_DEPTH + 1] = {false};
        int shown = 0;
        bots_row_t row;
        if (have_tree) {
          for (int i = 0; i < state->bot_tree_count; i++) {
            if (state->bot_tree[i].kind == 'd') continue; /* offline: below */
            bots_tree_row(state, i, last_at,
                          sizeof(last_at) / sizeof(last_at[0]), &row);
            if (pass == 0) {
              bots_widen(&row, &name_col, &ver_col, &up_col);
            } else {
              bots_emit(state, nick, &row, name_col, ver_col, up_col);
            }
            shown++;
          }
          continue;
        }

        bots_self_row(state, &row);
        if (pass == 0) bots_widen(&row, &name_col, &ver_col, &up_col);
        else bots_emit(state, nick, &row, name_col, ver_col, up_col);
        shown++;
        for (int i = 0; i < state->trusted_bot_count; i++) {
          if (shown >= cap) {
            if (pass == 1) rows_omitted++;
            continue;
          }
          bots_trusted_row(state, i, &row);
          if (pass == 0) {
            bots_widen(&row, &name_col, &ver_col, &up_col);
          } else {
            bots_emit(state, nick, &row, name_col, ver_col, up_col);
          }
          shown++;
        }
        if (pass == 1 && state->trusted_bot_count == 0)
          irc_printf(state, "PRIVMSG %s :| (no other bots known)\r\n", nick);
      }
      reply_rows_omitted(state, nick, rows_omitted, "bots");

      /* Disconnected bots, one message, newest last-seen first is not worth
       * a sort here -- the hub emits them in config order. */
      if (have_tree) {
        char offline[420];
        size_t off = 0;
        int listed = 0, omitted = 0;
        for (int i = 0; i < state->bot_tree_count; i++) {
          const bot_tree_row_t *r = &state->bot_tree[i];
          if (r->kind != 'd') continue;
          char ts_buf[48];
          if (r->uptime <= 0) {
            usnprintf(ts_buf, sizeof(ts_buf), "never");
          } else {
            time_t ls = r->uptime;
            struct tm *tm = gmtime(&ls);
            if (tm) strftime(ts_buf, sizeof(ts_buf), "%Y-%m-%d %H:%M UTC", tm);
            else    usnprintf(ts_buf, sizeof(ts_buf), "invalid");
          }
          char nm[sizeof(r->name)];
          usnprintf(nm, sizeof(nm), "%s", r->name[0] ? r->name : "(unnamed)");
          field_unescape_inplace(nm); /* a bot's nick travels escaped (plan H3) */
          int w = usnprintf(offline + off, sizeof(offline) - off, "%s%s (%s)",
                           off ? ", " : "", nm, ts_buf);
          if (w < 0 || (size_t)w >= sizeof(offline) - off) {
            offline[off] = '\0'; /* no half entry */
            omitted++;
            continue;
          }
          off += (size_t)w;
          listed++;
        }
        if (listed || omitted) {
          if (omitted)
            irc_printf(state, "PRIVMSG %s :| Disconnected: %s (+%d more)\r\n",
                       nick, offline, omitted);
          else
            irc_printf(state, "PRIVMSG %s :| Disconnected: %s\r\n", nick,
                       offline);
        }
      }

      if (have_tree) {
        time_t age = time(NULL) - state->bot_tree_ts;
        if (age > BOT_TREE_STALE_AFTER) {
          char ago[64];
          tree_fmt_uptime(ago, sizeof(ago), age);
          irc_printf(state,
                     "PRIVMSG %s :| (hub last refreshed this %s ago)\r\n",
                     nick, ago);
        }
      } else if (state->hub_count > 0) {
        irc_printf(state,
                   "PRIVMSG %s :| (no hub tree yet -- showing trusted bots "
                   "only)\r\n", nick);
      }
      irc_printf(state, "PRIVMSG %s :`----------------------------------------------------------------------------\r\n", nick);

    } else if (strcasecmp(command, "servers") == 0) {
      /* Every configured IRC server and its port.  A slot with no ':' uses
       * the bot's default port, so say so rather than printing a blank. */
      int host_w = 8;
      for (int i = 0; i < state->server_count; i++) {
        const char *s = state->server_list[i];
        if (!s) continue;
        const char *colon = strrchr(s, ':');
        int hl = colon ? (int)(colon - s) : (int)strlen(s);
        if (hl > host_w) host_w = hl;
      }
      /* The live link is irc_server_idx.  current_server_index is the rotation
       * cursor, which irc_connect advances PAST the slot it just dialled, so
       * using it here marks the next candidate instead of the server we are
       * actually on.  When down, that cursor is exactly what we want: the slot
       * the next attempt starts from (wrapped the way irc_pick_server wraps). */
      const bool srv_up = (state->status & S_CONNECTED) != 0;
      int connected_idx = srv_up ? state->irc_server_idx : -1;
      int next_idx = -1;
      if (connected_idx < 0) {
        next_idx = state->current_server_index;
        if (next_idx < 0 || next_idx >= state->server_count) next_idx = 0;
      }
      irc_printf(state, "PRIVMSG %s :| ircbot %s servers (%s)\r\n", nick,
                 BOT_VERSION,
                 pool_local_fallback(state) ? "local list, until the hub's pool arrives"
                 : state->hub_count > 0     ? "hub pool"
                                            : "local list");
      irc_printf(state, "PRIVMSG %s :+----------------------------------------------------------------------------\r\n", nick);
      int shown = 0, total = 0;
      const int cap = reply_row_cap(state); /* a DCC chat gets every row (BB-4) */
      for (int i = 0; i < state->server_count; i++)
        if (state->server_list[i]) total++;
      for (int i = 0; i < state->server_count && shown < cap; i++) {
        const char *s = state->server_list[i];
        if (!s) continue;
        char host[256];
        const char *port = "default";
        const char *colon = strrchr(s, ':');
        if (colon && colon[1]) {
          size_t hl = (size_t)(colon - s);
          if (hl >= sizeof(host)) hl = sizeof(host) - 1;
          memcpy(host, s, hl);
          host[hl] = '\0';
          port = colon + 1;
        } else {
          usnprintf(host, sizeof(host), "%s", s);
        }
        const char *marker = (i == connected_idx) ? "*"
                             : (i == next_idx)    ? ">"
                                                  : " ";
        char held[64];
        irc_server_block_desc(state, i, held, sizeof(held));
        char note[96] = "";
        if (held[0]) usnprintf(note, sizeof(note), "  [%s]", held);
        slot_tls_t stl;
        pool_slot_tls(state, i, host, colon && colon[1] ? atoi(colon + 1) : 6667, &stl);
        irc_printf(state, "PRIVMSG %s :| %s %-*s  port %-7s tls %-9s%s\r\n", nick,
                   marker, host_w, host, port, pool_slot_tls_word(&stl), note);
        shown++;
      }
      if (state->hub_count > 0 && !pool_local_fallback(state)) {
        /* Pool entries the dial list leaves out, and the dormant local list. */
        const pool_entry_t *un[MAX_POOL_SERVERS];
        int nu = pool_unlisted(state, un, MAX_POOL_SERVERS);
        total += nu + state->local_server_count;
        for (int i = 0; i < nu && shown < cap; i++, shown++) {
          if (pool_entry_eligible(un[i])) {
            irc_printf(state, "PRIVMSG %s :|   %-*s  port %-7d  [not in this bot's server order]\r\n",
                       nick, host_w, un[i]->s.host, un[i]->s.port);
            continue;
          }
          irc_printf(state, "PRIVMSG %s :|   %-*s  port %-7d  [%s%s%s]\r\n", nick, host_w,
                     un[i]->s.host, un[i]->s.port, pool_state_name(un[i]->s.state),
                     un[i]->s.seen[0] ? ": " : "", un[i]->s.seen);
        }
        for (int i = 0; i < state->local_server_count && shown < cap; i++, shown++)
          irc_printf(state, "PRIVMSG %s :|   %-*s  local (unused: hub-managed)\r\n", nick,
                     host_w, state->local_servers[i]);
        if (state->server_count == 0)
          irc_printf(state, "PRIVMSG %s :| %s\r\n", nick,
                     state->pool_known ? "no usable server in the pool: waiting for one"
                                       : "no server pool from the hub yet");
      }
      reply_rows_omitted(state, nick, total - shown, "servers");
      if (shown == 0 && state->hub_count == 0)
        irc_printf(state, "PRIVMSG %s :| (no servers configured)\r\n", nick);
      else if (connected_idx >= 0)
        irc_printf(state, "PRIVMSG %s :| '*' connected, [..] on hold\r\n", nick);
      else
        irc_printf(state,
                   "PRIVMSG %s :| not connected; '>' tried next, [..] on "
                   "hold\r\n", nick);
      irc_printf(state, "PRIVMSG %s :`----------------------------------------------------------------------------\r\n", nick);

    } else if (strcasecmp(command, "+server") == 0) {
      /* Hub-managed: an S| add pushed to the hub's pool (refused under opt
       * h).  Standalone: the local s| list.  pool.c, plan §5.5. */
      if (!arg1) {
        irc_printf(state,
                   "PRIVMSG %s :Syntax: +server <irc.server.net[:port]> [verify|noverify]\r\n",
                   nick);
        return;
      }
      char err[256];
      const char *tlsw = NULL;
      if (arg2 && *arg2) {
        if (strcasecmp(arg2, "verify") == 0 || strcasecmp(arg2, "noverify") == 0 ||
            strcasecmp(arg2, "off") == 0) {
          tlsw = arg2;
        } else {
          irc_printf(state, "PRIVMSG %s :Syntax: +server <irc.server.net[:port]> "
                            "[verify|noverify] (no word = plain text)\r\n", nick);
          return;
        }
      }
      if (servers_add_tls(state, arg1, tlsw, err, sizeof(err)))
        irc_printf(state, "PRIVMSG %s :Added server '%s' to the %s, tls %s%s.\r\n", nick, arg1,
                   state->hub_count > 0 ? "hub's pool" : "server list and saved config",
                   tlsw ? tlsw : "off",
                   tlsw ? (state->hub_count > 0 && !state->hub_link_v2
                               ? " (kept on this bot only: the hub is 2.5.6)" : "")
                        : " (plain text; add verify or noverify for TLS)");
      else
        irc_printf(state, "PRIVMSG %s :Error: %s.\r\n", nick, err);
    } else if (strcasecmp(command, "-server") == 0) {
      if (!arg1) {
        irc_printf(state, "PRIVMSG %s :Syntax: -server <server[:port]|uuid>\r\n", nick);
        return;
      }
      char err[320];
      if (servers_del(state, arg1, err, sizeof(err)))
        irc_printf(state, "PRIVMSG %s :Removed server '%s' from the %s.\r\n", nick, arg1,
                   state->hub_count > 0 ? "hub's pool" : "server list and saved config");
      else
        irc_printf(state, "PRIVMSG %s :Error: %s.\r\n", nick, err);
    } else if (strcasecmp(command, "update") == 0) {
      /* In-place 'update' is for standalone bots only.  A hub-configured bot is
       * upgraded by its hub (console-initiated rolling upgrade), never via an
       * IRC/DCC command.  The hub-driven path calls updater_perform_upgrade()
       * directly and is NOT gated here. */
      if (state->hub_count > 0) {
        irc_printf(state,
                   "PRIVMSG %s :Updates are hub-managed on this bot; run "
                   "upgrades from the hub console. In-place 'update' is only "
                   "available on standalone (hub-less) bots.\r\n",
                   nick);
      } else if (arg1)
        updater_perform_upgrade(state, nick, arg1);
      else
        updater_check_for_updates(state, nick);
    } else if (strcasecmp(command, "+hub") == 0) {
      /* +hub <host:port> <pubkey-b64>
       * The pubkey is the hub's 88-char combined Curve25519 public key (what
       * ./irchub -id and hub show print); the first 32 bytes, its Ed25519
       * half, are pinned.  The 44-char Ed25519 half alone is still taken:
       * it is what the bot's own h| lines hold, so a decrypted .ircbot.cnf
       * can be restored from. Per-hub keypairs mean the pinned key is REQUIRED:
       * the bot refuses to connect to a hub it can't authenticate. This
       * folds in the old 'sethubpub' behaviour per hub. */
      if (!arg1 || !arg2) {
        irc_printf(state,
                   "PRIVMSG %s :Syntax: +hub <host:port> <pubkey-b64>\r\n",
                   nick);
        return;
      }
      /* Validate address has a host and a numeric port. */
      const char *colon = strrchr(arg1, ':');
      char *port_end = NULL;
      long port_v = (colon && colon[1] >= '0' && colon[1] <= '9')
                        ? strtol(colon + 1, &port_end, 10) : 0;
      if (!colon || colon == arg1 || !port_end || *port_end != '\0' ||
          port_v < 1 || port_v > 65535 || strlen(arg1) >= sizeof(state->hubs[0].addr)) {
        irc_printf(state,
                   "PRIVMSG %s :Error: address must be HOST:PORT (e.g. "
                   "hub.example.com:7000).\r\n", nick);
        return;
      }
      /* Duplicate check (by address). */
      for (int i = 0; i < state->hub_count; i++) {
        if (strcasecmp(state->hubs[i].addr, arg1) == 0) {
          irc_printf(state,
                     "PRIVMSG %s :Error: Hub '%s' already exists. Remove it "
                     "with -hub first to change its key.\r\n", nick, arg1);
          return;
        }
      }
      /* Validate + decode the pinned pubkey before the capacity check, so
       * a malformed key is named as such even on a full list. */
      int dec_len = 0;
      unsigned char *dec = base64_decode(arg2, &dec_len);
      if (!dec || (dec_len != 32 && dec_len != HUB_KEY_RAW_LEN)) {
        irc_printf(state,
                   "PRIVMSG %s :Error: pubkey must be the hub's 88-char public "
                   "key (./irchub -id or hub show on that hub), or the 44-char "
                   "key of an h| line in this bot's config.\r\n", nick);
        if (dec) free(dec);
        return;
      }
      if (state->hub_count >= MAX_HUBS) {
        secure_wipe(dec, (size_t)dec_len);
        free(dec);
        irc_printf(state, "PRIVMSG %s :Error: Hub list is full.\r\n", nick);
        return;
      }
      hub_entry_t *he = &state->hubs[state->hub_count];
      memset(he, 0, sizeof(*he));
      usnprintf(he->addr, sizeof(he->addr), "%s", arg1);
      memcpy(he->ed_pub, dec, 32);
      he->ed_pub_set = true;
      if (dec_len == HUB_KEY_RAW_LEN) {
        memcpy(he->pub64, dec, HUB_KEY_RAW_LEN);
        he->pub64_set = true;
      }
      secure_wipe(dec, (size_t)dec_len);
      free(dec);
      state->hub_count++;
      /* The first hub: hub-managed from now on, so the dial list is the pool
       * (none yet: it stays on its current server, plan D13). */
      if (state->hub_count == 1) servers_rebuild(state);
      config_write_with_state_pass(state); /* pushes: its hl| list changed */
      irc_printf(state,
                 "PRIVMSG %s :Added Hub: %s (pubkey pinned)\r\n", nick, arg1);
      /* If we are not connected to any hub yet, try the new one now. */
      if (state->hub_fd == -1) {
        state->last_hub_connect_attempt = 0;
        hub_client_connect(state);
      }
    } else if (strcasecmp(command, "-hub") == 0) {
      if (!arg1) {
        irc_printf(state, "PRIVMSG %s :Syntax: -hub <host:port>\r\n", nick);
        return;
      }
      int found = -1;
      for (int i = 0; i < state->hub_count; i++)
        if (strcasecmp(state->hubs[i].addr, arg1) == 0) {
          found = i;
          break;
        }
      if (found != -1) {
        // Check if this is the currently connected hub
        bool is_current_hub = (state->hub_connected &&
                               strcmp(state->current_hub, arg1) == 0);
        /* A dial in flight to this entry carries a copy of its pinned key:
         * tear it down too (review 2026-12-13 CM-7) */
        if (!is_current_hub && state->hub_dial_idx == found &&
            (state->hub_connecting || state->hub_fd != -1))
          is_current_hub = true;

        // If removing the currently connected hub, disconnect first
        if (is_current_hub) {
          irc_printf(state, "PRIVMSG %s :Disconnecting from current hub: %s\r\n",
                     nick, arg1);
          hub_client_disconnect(state);
        }

        // Remove the hub from the list (shift entries down, wiping the key)
        secure_wipe(&state->hubs[found], sizeof(state->hubs[found]));
        for (int i = found; i < state->hub_count - 1; i++)
          state->hubs[i] = state->hubs[i + 1];
        state->hub_count--;
        memset(&state->hubs[state->hub_count], 0,
               sizeof(state->hubs[state->hub_count]));
        /* the per-index state moves with the array (CM-7) */
        for (int i = found; i < MAX_HUBS - 1; i++)
          state->hub_net_refused[i] = state->hub_net_refused[i + 1];
        state->hub_net_refused[MAX_HUBS - 1] = 0;
        {
          unsigned low = found > 0 ? ((1u << found) - 1u) : 0u;
          state->hub_tried = (state->hub_tried & low) | ((state->hub_tried >> 1) & ~low);
        }
        if (state->hub_dial_idx == found) state->hub_dial_idx = -1;
        else if (state->hub_dial_idx > found) state->hub_dial_idx--;
        /* The last hub gone: the bot is standalone and keeps the servers it
         * knew -- the usable pool becomes its s| list (plan §5.1, Q4). */
        if (state->hub_count == 0) pool_go_hubless(state);
        config_write_with_state_pass(state); /* pushes: its hl| list changed */
        irc_printf(state, "PRIVMSG %s :Removed Hub: %s\r\n", nick, arg1);
        if (state->hub_count == 0)
          irc_printf(state, "PRIVMSG %s :Now standalone: %d local server%s.\r\n", nick,
                     state->local_server_count, state->local_server_count == 1 ? "" : "s");

        // If we disconnected and there are other hubs available, reconnect
        if (is_current_hub && state->hub_count > 0) {
          irc_printf(state, "PRIVMSG %s :Reconnecting to another hub...\r\n", nick);
          state->last_hub_connect_attempt = 0; // Reset cooldown
          hub_client_connect(state);
        } else if (is_current_hub && state->hub_count == 0) {
          irc_printf(state, "PRIVMSG %s :No other hubs available to connect to.\r\n",
                     nick);
        }
      } else {
        irc_printf(state, "PRIVMSG %s :Error: Hub '%s' not found.\r\n",
                   nick, arg1);
      }
    } else if (strcasecmp(command, "rekey") == 0) {
      /* Rotate the bot's own Curve25519 identity keypair.
       *
       * Trust model: the bot generates the new keypair locally (the private
       * key never leaves this host) and pushes only the new PUBLIC key to the
       * hub. The push rides the CURRENT authenticated session, so possession
       * of the OLD private key authorises the rotation — only the legitimate
       * bot can rekey itself, and only its own record (the hub keys the entry
       * by the authenticated client UUID). The hub is the source of trust: it
       * stores the new pub, re-verifies us against it on reconnect, and fans
       * it out to peer hubs. The UUID is unchanged.
       *
       * 2.5.7 hub link (review 2026-12-13 CM-4): the new key is saved as
       * pending (kn|) and its public half pushed; the bot signs with it only
       * once the hub's CMD_REKEY_ACK says the hub stores it, and a link lost
       * before that answer is settled at the next login
       * (hub_client_rekey_start and the rekey_* helpers in hub_client.c).
       *
       * 2.5.6 hub (no ack; this path goes in 2.5.8): push the new pub FIRST
       * and commit the new private key locally only if that send succeeded.
       * A link that drops after the frame was written but before the hub
       * stored it leaves us holding a key the hub never saw (an operator
       * repairs it from the hub console). */
      if (state->hub_count == 0) {
        irc_printf(state,
                   "PRIVMSG %s :Error: no hub configured; nothing to rekey.\r\n",
                   nick);
        return;
      }
      if (!state->hub_authenticated || state->hub_fd == -1) {
        irc_printf(state,
                   "PRIVMSG %s :Error: not authenticated to a hub. Rekey needs "
                   "an active session so the new key is pushed under the old "
                   "one. Try again once connected.\r\n", nick);
        return;
      }

      if (hub_client_link_takes_rekey_ack(state)) {
        int rc = hub_client_rekey_start(state, nick);
        if (rc == REKEY_SENT) {
          unsigned char pp[HUB_KEY_RAW_LEN];
          char rfp[KEY_FP_LEN + 1] = "?";
          if (crypto_combined_pub_from_priv(state->hub_key_pending_raw, pp))
            crypto_key_fingerprint(pp, rfp);
          secure_wipe(pp, sizeof(pp));
          irc_printf(state,
                     "PRIVMSG %s :New key %s sent to the hub; it is used once the hub "
                     "confirms it (you are told here). Clients then re-auth "
                     "(/botforget %s).\r\n", nick, rfp, state->current_nick);
        } else {
          irc_printf(state, "PRIVMSG %s :Error: %s; key left UNCHANGED.\r\n", nick,
                     rc == REKEY_BUSY     ? "a rekey is already waiting for the hub's confirmation"
                     : rc == REKEY_NOSAVE ? "the new key could not be saved to the config file"
                     : rc == REKEY_NOPUSH ? "failed to push the new pubkey to the hub"
                                          : "keypair generation failed");
        }
        return;
      }

      unsigned char new_priv[HUB_KEY_RAW_LEN], new_pub[HUB_KEY_RAW_LEN];
      if (!crypto_generate_combined_keypair(new_priv, new_pub)) {
        irc_printf(state,
                   "PRIVMSG %s :Error: keypair generation failed.\r\n", nick);
        return;
      }
      char *new_priv_b64 = base64_encode(new_priv, HUB_KEY_RAW_LEN);
      char *new_pub_b64  = base64_encode(new_pub,  HUB_KEY_RAW_LEN);
      if (!new_priv_b64 || !new_pub_b64) {
        if (new_priv_b64) { secure_wipe(new_priv_b64, strlen(new_priv_b64)); free(new_priv_b64); }
        if (new_pub_b64) free(new_pub_b64);
        secure_wipe(new_priv, sizeof(new_priv));
        secure_wipe(new_pub, sizeof(new_pub));
        irc_printf(state, "PRIVMSG %s :Error: base64 encode failed.\r\n", nick);
        return;
      }

      /* 1) Push the new PUBLIC key to the hub under the current session. */
      if (!hub_client_push_delta(state, "pub", new_pub_b64, time(NULL))) {
        secure_wipe(new_priv, sizeof(new_priv));
        secure_wipe(new_pub, sizeof(new_pub));
        secure_wipe(new_priv_b64, strlen(new_priv_b64));
        free(new_priv_b64);
        free(new_pub_b64);
        irc_printf(state,
                   "PRIVMSG %s :Error: failed to push new pubkey to hub; key "
                   "left UNCHANGED.\r\n", nick);
        return;
      }

      /* 2) Commit the new PRIVATE key locally: mlock'd raw cache, the base64
       *    serialization field, and the encrypted config on disk. */
      OPENSSL_cleanse(state->hub_key_raw, sizeof(state->hub_key_raw));
      memcpy(state->hub_key_raw, new_priv, HUB_KEY_RAW_LEN);
      secure_wipe(state->hub_key, sizeof(state->hub_key));
      usnprintf(state->hub_key, sizeof(state->hub_key), "%s", new_priv_b64);
      bot_self_pub_refresh(state);
      /* an older pending key (kn|) of a 2.5.7 link must not outlive this one: the
       * next v2 login would push and promote it over the key announced here */
      hub_client_rekey_clear(state);
      bool rekey_saved = config_write_with_state_pass(state);
      if (!rekey_saved) {
        irc_printf(state,
                   "PRIVMSG %s :WARNING: the new key could NOT be saved to the "
                   "config file; a restart would come back on the OLD key while "
                   "the hub holds the new one. Fix the disk problem; an operator can "
                   "repair the key from the hub console.\r\n", nick);
        log_message(L_INFO, state,
                    "[HUB] Rekey: config write FAILED; this key is not on disk\n");
      }

      char rfp[KEY_FP_LEN + 1];
      crypto_key_fingerprint(new_pub, rfp);
      irc_printf(state,
                 "PRIVMSG %s :✓ Rekeyed (new key %s). New pubkey pushed to "
                 "hub; reconnecting with new key. Clients must re-auth "
                 "(/botforget %s).\r\n", nick, rfp, state->current_nick);
      log_message(L_INFO, state,
                  "[HUB] Rekey: generated new identity, pushed new pub to hub, "
                  "reconnecting.\n");

      secure_wipe(new_priv, sizeof(new_priv));
      secure_wipe(new_pub, sizeof(new_pub));
      secure_wipe(new_priv_b64, strlen(new_priv_b64));
      free(new_priv_b64);
      free(new_pub_b64);

      /* 3) Reconnect so the hub re-verifies us against the new pub. */
      hub_client_disconnect(state);
      state->last_hub_connect_attempt = 0;
      hub_client_connect(state);
    } else if (strcasecmp(command, "chanmode") == 0) {
      chancmd_chanmode(state, nick, auth_user, argline);
    } else if (strcasecmp(command, "chanset") == 0) {
      chancmd_chanset(state, nick, auth_user, argline);
    } else if (strcasecmp(command, "+ban") == 0) {
      chancmd_ban_add(state, nick, auth_user, argline);
    } else if (strcasecmp(command, "-ban") == 0) {
      chancmd_ban_del(state, nick, auth_user, argline);
    } else if (strcasecmp(command, "bans") == 0) {
      chancmd_bans(state, nick, argline);
    } else if (strcasecmp(command, "chkey") == 0 && isupport_is_channel(state, arg1)) {
      /* chkey #chan <key>: kept as chanmode #chan +k <key> (modes.md §5.2) */
      char kargs[MAX_CHAN + MAX_KEY + 8];
      if (!arg2 || usnprintf(kargs, sizeof(kargs), "%s +k %s", arg1, arg2) >=
                       (int)sizeof(kargs))
        irc_printf(state, "PRIVMSG %s :Syntax: chkey <#channel> <key>\r\n", nick);
      else
        chancmd_chanmode(state, nick, auth_user, kargs);
      secure_wipe(kargs, sizeof(kargs));
    } else if (strcasecmp(command, "chkey") == 0) {
      /* chkey <name> <pubkey> — admins change anyone's key (opers: own only,
       * handled in the oper branch).  UUID, masks and history are kept. */
      if (!arg1 || !arg2) {
        irc_printf(state, "PRIVMSG %s :Syntax: chkey <name> <pubkey>\r\n", nick);
        return;
      }
      user_record_t *ck = NULL;
      for (int i = 0; i < state->user_record_count; i++) {
        if (state->user_records[i].is_active &&
            strcasecmp(state->user_records[i].name, arg1) == 0) {
          ck = &state->user_records[i]; break;
        }
      }
      if (!ck) { irc_printf(state, "PRIVMSG %s :Error: user '%s' not found.\r\n", nick, arg1); return; }
      if (!user_key_arg_ok(state, nick, arg2, ck, "chkey")) return;
      set_user_key(state, ck, arg2);
      char kfp[KEY_FP_LEN + 1];
      user_key_fp(ck, kfp);
      irc_printf(state, "PRIVMSG %s :Key for %s changed (key %s). They must "
                        "use the new private key from now on.\r\n",
                 nick, ck->name, kfp);

    } else if (strcasecmp(command, "help") == 0) {
      if (!arg1) {
        irc_printf(state, "PRIVMSG %s : | " BOT_NAME " " BOT_VERSION " help\r\n", nick);
        irc_printf(state, "PRIVMSG %s : +----------------------------------------------------------------------------\r\n", nick);
        irc_printf(state, "PRIVMSG %s : | \r\n", nick);
        help_admin_list(state, nick, auth_user);
        irc_printf(state, "PRIVMSG %s : |   'help auth' explains how clients sign in with their key\r\n", nick);
        irc_printf(state, "PRIVMSG %s : |\r\n", nick);
        irc_printf(state, "PRIVMSG %s : `----------------------------------------------------------------------------\r\n", nick);
      } else {
        if (strcasecmp(arg1, "die") == 0) {
          irc_printf(state,
                     "PRIVMSG %s :Syntax: die - Kills the bot process.\r\n",
                     nick);
        } else if (strcasecmp(arg1, "jump") == 0) {
          irc_printf(
              state,
              "PRIVMSG %s :Syntax: jump [server] - Jump to the next IRC server, "
              "or to a specific server by hostname (port-independent match). "
              "Servers that banned or throttled the bot are skipped; naming one "
              "clears its hold and retries it now.\r\n",
              nick);
        } else if (strcasecmp(arg1, "op") == 0 || strcasecmp(arg1, "unban") == 0 ||
                   strcasecmp(arg1, "key") == 0 || strcasecmp(arg1, "invite") == 0) {
          help_user_chan(state, nick, arg1);
        } else if (strcasecmp(arg1, "status") == 0) {
          irc_printf(state, "PRIVMSG %s :Syntax: status - Show bot status.\r\n",
                     nick);
        } else if (strcasecmp(arg1, "givenick") == 0) {
          irc_printf(
              state,
              "PRIVMSG %s :Syntax: givenick - Temporarily changes the bot nick "
              "to an alternate. Will try to regain primary nick after 20 "
              "seconds until it accomplishes the task.\r\n",
              nick);
        } else if (strcasecmp(arg1, "chnick") == 0) {
          irc_printf(state,
                     "PRIVMSG %s :Syntax: chnick <oldnick> <newnick> - Renames "
                     "a bot, admin, or oper. Nicks must be unique across all types. "
                     "For bots, propagates the change via hub mesh.\r\n",
                     nick);
        } else if (strcasecmp(arg1, "+server") == 0) {
          irc_printf(state,
                     "PRIVMSG %s :Syntax: +server <irc.network.net:6667> [verify|noverify] - "
                     "Add another irc server to the bot's server list. Port not "
                     "required. No word = plain text on any port; verify = TLS with the "
                     "certificate checked, noverify = TLS, any certificate.\r\n",
                     nick);
        } else if (strcasecmp(arg1, "-server") == 0) {
          irc_printf(state,
                     "PRIVMSG %s :Syntax: -server <irc.network.net:6667> - "
                     "Removes a server from the bot's server list. Specify "
                     "server as it is listed in 'status' command.\r\n",
                     nick);
        } else if (strcasecmp(arg1, "servers") == 0) {
          irc_printf(state,
                     "PRIVMSG %s :Syntax: servers - List every configured IRC "
                     "server and its port. '*' marks the one we are on, '>' "
                     "the one selected, and [..] a ban or throttle hold.\r\n",
                     nick);
        } else if (strcasecmp(arg1, "bots") == 0) {
          irc_printf(state,
                     "PRIVMSG %s :Syntax: bots - Draw the bot tree: this bot's "
                     "hub at the root, peer hubs beneath it, each hub's bots "
                     "under it.\r\n", nick);
          irc_printf(state,
                     "PRIVMSG %s :  Every row shows version with its code base "
                     "(2.4.0 (c) or 2.4.0 (rs)), uptime and IRC "
                     "server (hubs show '(hub)'). Bots that are known but "
                     "offline are listed last with their last-seen time. "
                     "With no hub, all trusted bots list on one branch.\r\n",
                     nick);
        } else if (strcasecmp(arg1, "admins") == 0) {
          irc_printf(state, "PRIVMSG %s :Syntax: admins - List all admins.\r\n", nick);
        } else if (strcasecmp(arg1, "opers") == 0) {
          irc_printf(state, "PRIVMSG %s :Syntax: opers - List all opers.\r\n", nick);
        } else if (strcasecmp(arg1, "+admin") == 0) {
          irc_printf(state,
                     "PRIVMSG %s :Syntax: +admin <name> <pubkey> <nick!user@host> <+a|flags> - "
                     "Add a named admin with a first usermask and their flags (needs +a). Name must be unique across admins and opers.\r\n", nick);
          irc_printf(state,
                     "PRIVMSG %s :  flags: +a = full admin; else the letters of what they may change: "
                     "b bots, c channels, h hub, o opers, u upgrades. e.g. +admin dana <key> dana!*@* +chu\r\n", nick);
          help_keypair(state, nick);
        } else if (strcasecmp(arg1, "chattr") == 0) {
          irc_printf(state,
                     "PRIVMSG %s :Syntax: chattr <name> <+x-y|letters> - Change an admin's flags (needs +a): "
                     "+b-u adds b and removes u, chu or +a replaces them all. The last +a admin keeps +a.\r\n", nick);
        } else if (strcasecmp(arg1, "chanoper") == 0) {
          irc_printf(state,
                     "PRIVMSG %s :Syntax: chanoper add|del <#chan|*> <oper> - Give an oper a channel or take it "
                     "away (needs +o). * = every channel; add * drops the channels, add #c drops *, del * removes all.\r\n", nick);
        } else if (strcasecmp(arg1, "-admin") == 0) {
          irc_printf(state,
                     "PRIVMSG %s :Syntax: -admin <name> - Remove admin and all their masks.\r\n", nick);
        } else if (strcasecmp(arg1, "+oper") == 0) {
          irc_printf(state,
                     "PRIVMSG %s :Syntax: +oper <name> <pubkey> <nick!user@host> <*|#chan,#chan> - "
                     "Add a named oper with a first usermask and their channels (needs +o). Opers may use "
                     "op, invite, unban, key on their channels, chkey (own key) and help.\r\n", nick);
          help_keypair(state, nick);
        } else if (strcasecmp(arg1, "-oper") == 0) {
          irc_printf(state,
                     "PRIVMSG %s :Syntax: -oper <name> - Remove oper and all their masks.\r\n", nick);
        } else if (strcasecmp(arg1, "+usermask") == 0) {
          irc_printf(state,
                     "PRIVMSG %s :Syntax: +usermask <name> <mask> - Add a usermask to admin or oper.\r\n", nick);
        } else if (strcasecmp(arg1, "-usermask") == 0) {
          irc_printf(state,
                     "PRIVMSG %s :Syntax: -usermask <name> <mask> - Remove a specific usermask from admin or oper.\r\n", nick);
        } else if (strcasecmp(arg1, "chkey") == 0) {
          irc_printf(state,
                     "PRIVMSG %s :Syntax: chkey <name> <pubkey> - Replace the public key of a named admin or oper "
                     "(UUID and usermasks are kept). Opers may only change their own key.\r\n", nick);
          help_keypair(state, nick);
        } else if (strcasecmp(arg1, "chanmode") == 0) {
          irc_printf(state,
                     "PRIVMSG %s :Syntax: chanmode <#channel> [<modes> [args]|-] - Show, set or reset "
                     "the channel's stored modes (i m n p s t k l). +k takes a key and +l a limit "
                     "(1..99999) as arguments, left to right; '-' goes back to the network default (built-in +nt). "
                     "The modes are applied once if this bot is opped; with +enforcemodes the bots "
                     "keep them. chkey <#channel> <key> is chanmode <#channel> +k <key>.\r\n", nick);
        } else if (strcasecmp(arg1, "chanset") == 0) {
          irc_printf(state,
                     "PRIVMSG %s :Syntax: chanset <#channel|default> [+opt -opt ...] [<name> <value|default>] "
                     "[flood <type> <N:S|off|default>] - Show or change channel settings.\r\n", nick);
          irc_printf(state,
                     "PRIVMSG %s :  On/off options take +name or -name; the others take a value or "
                     "'default' (inherit again); a flood takes N:S (more than N in S seconds), off or "
                     "default. Only unauthorised members are acted on, by an opped bot. Setting "
                     "(built-in default): what it does --\r\n", nick);
          for (int i = 0;; i++) {
            char def[24];
            const char *what;
            if (!chancfg_item_help(i, def, sizeof(def), &what))
              break;
            const char *name = chancfg_item_name(i, true);
            if (!name)
              continue;
            bool net_only = !chancfg_item_name(i, false);
            irc_printf(state, "PRIVMSG %s :  %s (%s)%s: %s\r\n", nick, name, def,
                       net_only ? " [default only]" : "", what);
          }
        } else if (strcasecmp(arg1, "+ban") == 0) {
          irc_printf(state,
                     "PRIVMSG %s :Syntax: +ban <#channel|*> <nick!user@host> [<minutes>|perm] [sticky] [reason] - "
                     "Add a network ban (permanent unless a time is given; '*' = every channel). Refused "
                     "if the mask would hit a bot or an authorised user.\r\n", nick);
        } else if (strcasecmp(arg1, "-ban") == 0) {
          irc_printf(state,
                     "PRIVMSG %s :Syntax: -ban <#channel|*> <nick!user@host> - Remove a network ban.\r\n", nick);
        } else if (strcasecmp(arg1, "bans") == 0) {
          irc_printf(state,
                     "PRIVMSG %s :Syntax: bans [#channel|*] - List the network bans (all, or one channel's "
                     "plus the '*' ones).\r\n", nick);
        } else if (strcasecmp(arg1, "auth") == 0) {
          help_auth(state, nick);
        } else if (strcasecmp(arg1, "dcc") == 0) {
          irc_printf(state,
                     "PRIVMSG %s :Syntax: dcc - Open a DCC chat with this bot "
                     "for long replies. The bot never accepts connections: it "
                     "sends a passive offer and connects out to the port your "
                     "client opens, so open your client's DCC port range in "
                     "your firewall and set its DCC address to your public "
                     "IP.\r\n", nick);
          irc_printf(state,
                     "PRIVMSG %s :Commands in the chat are still sealed: "
                     "while it is open, the client script seals what you "
                     "type there (and /botcmd <bot> <command>) and the replies "
                     "come back there; anything unsealed closes it. A command "
                     "sent by PRIVMSG is still answered by PRIVMSG. Admins "
                     "only.\r\n", nick);
        } else if (strcasecmp(arg1, "match") == 0) {
          irc_printf(state,
                     "PRIVMSG %s :Syntax: match <name|*> - Show all records for a user, or * for all users.\r\n", nick);
        } else if (strcasecmp(arg1, "+bot") == 0) {
          irc_printf(
              state,
              "PRIVMSG %s :Syntax: +bot <nick!user@host> <uuid> <pubkey> - "
              "Standalone bots only (hub-managed bots get peers from the hub): "
              "trust another bot for encrypted bot-to-bot commands. Copy the "
              "UUID and Pubkey from that bot's 'status' (or run ./ircbot -id "
              "on its host). The mask should be the one the network shows for "
              "it.\r\n",
              nick);
        } else if (strcasecmp(arg1, "-bot") == 0) {
          irc_printf(state,
                     "PRIVMSG %s :Syntax: -bot <nick*!*user@hostmask.com> - "
                     "Removes a bot from the known bot list as shown in the "
                     "'status' command.\r\n",
                     nick);
        } else if (strcasecmp(arg1, "setlog") == 0) {
          irc_printf(state,
                     "PRIVMSG %s :Syntax: setlog <loglevel> [maxbytes] - Set "
                     "loglevel for output to a log file, and optionally its "
                     "size cap. 0=NONE,15=INFO,63=DEBUG.\r\n",
                     nick);
        } else if (strcasecmp(arg1, "getlog") == 0) {
          irc_printf(state,
                     "PRIVMSG %s :Syntax: getlog <loglevel> [lines]. Get "
                     "latest logs for requested loglevel. Levels are 'msg' "
                     "'ctcp' 'info' 'cmd' 'raw' 'debug'. Default number of "
                     "lines: %d. Max number of lines: %d.\r\n",
                     nick, DEFAULT_LOG_LINES, MAX_LOG_LINES);
        } else if (strcasecmp(arg1, "update") == 0) {
          irc_printf(state,
                     "PRIVMSG %s :Syntax: update without argument shows "
                     "available versions. "
                     "Run with update <ver> to download/compile/and update bot "
                     "binary.\r\n",
                     nick);
        } else if (strcasecmp(arg1, "join") == 0) {
          irc_printf(
              state,
              "PRIVMSG %s :Syntax: join <#channel> - Joins a channel.\r\n",
              nick);
        } else if (strcasecmp(arg1, "part") == 0) {
          irc_printf(
              state,
              "PRIVMSG %s :Syntax: part <#channel> - Parts a channel.\r\n",
              nick);
        } else if (strcasecmp(arg1, "+hub") == 0) {
          irc_printf(
              state,
              "PRIVMSG %s :Syntax: +hub <host:port> <pubkey-b64> - Add a hub "
              "and pin its public key (the 88-char public "
              "key line of hub show in that hub's console, or of ./irchub -id "
              "on its host).\r\n",
              nick);
        } else if (strcasecmp(arg1, "-hub") == 0) {
          irc_printf(
              state,
              "PRIVMSG %s :Syntax: -hub <host:port> - Remove a configured "
              "hub.\r\n",
              nick);
        } else if (strcasecmp(arg1, "rekey") == 0) {
          irc_printf(
              state,
              "PRIVMSG %s :Syntax: rekey - Generate a new Curve25519 identity "
              "keypair locally, push the new public key to the hub, and "
              "reconnect. UUID is unchanged. Requires an active hub session. "
              "Clients holding the old key must re-auth (/botforget <bot>).\r\n",
              nick);
        } else {
          irc_printf(state,
                     "PRIVMSG %s :No help available for command '%s'.\r\n",
                     nick, arg1);
        }
      }
    } else {
      irc_printf(state, "PRIVMSG %s :Unknown command '%s' (try help)\r\n", nick,
                 command);
    }

  } else if (is_op) {
    /* an oper: op / invite / unban / key on the channels it is bound to
     * (user_flags plan U7), chkey for its own key, help */
    if (strcasecmp(command, "op") == 0 || strcasecmp(command, "invite") == 0 ||
        strcasecmp(command, "unban") == 0 || strcasecmp(command, "key") == 0) {
      char kind[8];
      usnprintf(kind, sizeof(kind), "%s", command);
      for (char *k = kind; *k; k++) *k = (char)tolower((unsigned char)*k);
      user_chan_command(state, nick, user_host, auth_user, kind, arg1);
    } else if (strcasecmp(command, "chkey") == 0) {
      /* Opers can only change their own key (refused under opt 'h', like
       * every other local mutation of a hub-authoritative record). */
      if (is_opt_set(state, OPT_HUB_ONLY_MUTATIONS)) {
        irc_printf(state,
                   "PRIVMSG %s :Error: 'chkey' is disabled — network is in "
                   "hub-only-mutation mode (opt 'h'). Ask a hub admin.\r\n",
                   nick);
        return;
      }
      if (!arg1 || !arg2) {
        irc_printf(state, "PRIVMSG %s :Syntax: chkey <yourname> <pubkey>\r\n", nick); return;
      }
      if (!auth_user || strcasecmp(auth_user->name, arg1) != 0) {
        irc_printf(state, "PRIVMSG %s :Error: opers may only change their own key.\r\n", nick); return;
      }
      if (!user_key_arg_ok(state, nick, arg2, auth_user, "chkey")) return;
      set_user_key(state, auth_user, arg2);
      char kfp[KEY_FP_LEN + 1];
      user_key_fp(auth_user, kfp);
      irc_printf(state, "PRIVMSG %s :Your key has been changed (key %s). Use "
                        "the new private key from now on.\r\n", nick, kfp);
    } else if (strcasecmp(command, "help") == 0) {
      if (!arg1) {
        irc_printf(state, "PRIVMSG %s : | " BOT_NAME " " BOT_VERSION " help\r\n", nick);
        irc_printf(state, "PRIVMSG %s : +----------------------------------------------------------------------------\r\n", nick);
        irc_printf(state, "PRIVMSG %s : | \r\n", nick);
        irc_printf(state, "PRIVMSG %s : |   op, invite, unban, key, chkey, help\r\n", nick);
        {
          char cl[256];
          access_user_chans(state, auth_user ? auth_user->uuid : "", cl, sizeof(cl));
          irc_printf(state, "PRIVMSG %s : |   your channels: %s\r\n", nick,
                     !cl[0] ? "none" : strcmp(cl, "*") == 0 ? "every channel" : cl);
        }
        irc_printf(state, "PRIVMSG %s : |\r\n", nick);
        irc_printf(state, "PRIVMSG %s : `----------------------------------------------------------------------------\r\n", nick);
      } else {
        if (strcasecmp(arg1, "op") == 0 || strcasecmp(arg1, "invite") == 0 ||
            strcasecmp(arg1, "unban") == 0 || strcasecmp(arg1, "key") == 0) {
          help_user_chan(state, nick, arg1);
        } else if (strcasecmp(arg1, "chkey") == 0) {
          irc_printf(state, "PRIVMSG %s :Syntax: chkey <yourname> <pubkey> - Replace your own public key.\r\n", nick);
          help_keypair(state, nick);
        } else if (strcasecmp(arg1, "auth") == 0) {
          help_auth(state, nick);
        } else if (strcasecmp(arg1, "help") == 0) {
          irc_printf(state, "PRIVMSG %s :Syntax: help [command] - Show available commands.\r\n", nick);
        } else {
          irc_printf(state, "PRIVMSG %s :No help available for command '%s'.\r\n", nick, arg1);
        }
      }
    }
    /* anything else from an oper (admin-only verbs included) gets no reply:
     * an oper is not told which admin commands exist (CM-12, test_20) */
  }
}

#define _POSIX_C_SOURCE 200809L
#include "bot.h"
#include "bot_resolve.h"
#include "utf8_cut.h"
#include "cfg_delta.h"
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static hub_auth_state_t auth_state = HUB_AUTH_NONE;

/* 2.5.7 (HC-1): this dial's handshake.  g_auth_nonce is the bot's fresh
 * nonce, sent after the uuid and covered by both signatures and the session
 * KDF; wiped once the key is derived and the answer signed, and on every
 * teardown.  g_auth_v2: this dial sent the v2 (68-byte) frame.
 * g_auth_answered: the hub sent a frame on it; g_auth_closed: the hub closed
 * it first (a 2.5.6 hub drops the v2 frame that way, or a hub refused the
 * answer we signed on an earlier read).  An answer signed in the same read
 * that brought the close was never seen by the hub: a plain disconnect. */
static unsigned char g_auth_nonce[BOT_AUTH_NONCE_LEN];
static bool g_auth_v2;
static bool g_auth_answered;
static bool g_auth_closed;

static void hub_auth_nonce_wipe(void) {
  secure_wipe(g_auth_nonce, sizeof(g_auth_nonce));
}

/* Review 15b: the hub link is read without blocking into g_hub_rx, and
 * every whole frame in it is handled.  The blocking reads waited for a whole
 * frame, so a hub (or anything on the path) that stopped mid-frame froze the
 * bot until the 120 s watchdog -- IRC pings unanswered.  A frame left half
 * there now just waits; the watchdog still drops a link that never finishes
 * one.  g_hub_rx_gen moves on every reset, so a frame whose handling drops
 * or redials the link ends the pass over the old buffer. */
static unsigned char *g_hub_rx;
static size_t g_hub_rx_len;
static unsigned g_hub_rx_gen;
#define HUB_RX_CAP ((size_t)4 + MAX_HUB_FRAME)

static void hub_rx_reset(void) {
  if (g_hub_rx) secure_wipe(g_hub_rx, g_hub_rx_len);
  g_hub_rx_len = 0;
  g_hub_rx_gen++;
}

static time_t last_pong_sent = 0;

void hub_client_init(bot_state_t *state) {
  state->hub_fd = -1;
  state->hub_connected = false;
  state->hub_connecting = false;
  state->hub_authenticated = false;
  state->last_hub_connect_attempt = 0;
  state->hub_retry_delay = 0;
  state->hub_tried = 0;
  state->hub_dial_idx = -1;
  state->hub_rounds_failed = 0;
  state->hub_cfg_synced = false;
  state->last_hub_ping_time = 0;
  state->last_hub_activity = 0;
  state->hub_connect_time = 0;
  memset(state->hub_session_key, 0, 32);
  auth_state = HUB_AUTH_NONE;
  last_pong_sent = 0;
}

/* Review 16: the hub dial in flight.  hub_client_connect resolves the hub
 * and starts a non-blocking connect to each address in turn; its socket is
 * state->hub_fd, not yet hub_connected, and the main loop watches it for
 * writability (hub_client_dial_ready).  An address that does not answer in
 * HUB_DIAL_TIMEOUT is given up for the next, as the blocking dial did. */
static struct addrinfo *g_dial_res, *g_dial_ai;
static time_t g_dial_started;
static int g_dial_flags;
static char g_dial_hub[256];
/* The hub name being looked up on a resolver thread (bot_resolve.c): its job
 * id (0 = none), when it started, and the name for the log line.  Not a
 * timeout code of getaddrinfo's: */
#define HUB_RESOLVE_TIMED_OUT (-0x7ffe)
static uint64_t g_dial_rid;
static time_t g_dial_rid_started;
static char g_dial_host[256];

static void hub_dial_free(void) {
  if (g_dial_rid) bot_resolve_cancel(g_dial_rid); /* a late answer is dropped */
  g_dial_rid = 0;
  if (g_dial_res) freeaddrinfo(g_dial_res);
  g_dial_res = g_dial_ai = NULL;
}

static void hub_dial_up(bot_state_t *state, int sockfd);

/* Hubs that can be dialed (a pinned key): bit i = hubs[i]. */
static unsigned hub_dialable(const bot_state_t *state) {
  unsigned m = 0;
  time_t now = time(NULL);
  for (int i = 0; i < state->hub_count && i < MAX_HUBS; i++)
    if (state->hubs[i].addr[0] && state->hubs[i].ed_pub_set &&
        state->hub_net_refused[i] <= now) /* 2.5.5: not one in another network */
      m |= 1u << i;
  return m;
}

/* A dial or handshake that never became a link: the next untried hub of
 * the round at once; a round with none left waits (doubling) and restarts. */
static void hub_attempt_failed(bot_state_t *state) {
  unsigned left = hub_dialable(state) & ~state->hub_tried;
  if (left) {
    state->hub_retry_delay = 0;
    return;
  }
  state->hub_tried = 0;
  if (state->hub_rounds_failed < 8) state->hub_rounds_failed++;
  int d = HUB_RECONNECT_DELAY;
  for (int i = 1; i < state->hub_rounds_failed && d < HUB_ROUND_BACKOFF_MAX; i++) d *= 2;
  if (d > HUB_ROUND_BACKOFF_MAX) d = HUB_ROUND_BACKOFF_MAX;
  state->hub_retry_delay = d + rand() % HUB_ROUND_JITTER;
  log_message(L_INFO, state, "[HUB] No hub answered (%d known); next round in %d s\n",
              state->hub_count, state->hub_retry_delay);
}

/* A random untried dialable hub; a finished round starts a new one. */
static int hub_pick(bot_state_t *state) {
  unsigned ok = hub_dialable(state);
  if (!ok) return -1;
  /* bot move: the hub an admin named goes first, once */
  int want = state->hub_move_to - 1;
  state->hub_move_to = 0;
  if (want >= 0 && want < MAX_HUBS && (ok & (1u << want))) return want;
  unsigned left = ok & ~state->hub_tried;
  if (!left) {
    state->hub_tried = 0;
    left = ok;
  }
  int n = 0, idx[MAX_HUBS];
  for (int i = 0; i < MAX_HUBS; i++)
    if (left & (1u << i)) idx[n++] = i;
  return idx[rand() % n];
}

/* Start a connect to g_dial_ai or the next address that takes one. */
static void hub_dial_next(bot_state_t *state) {
  for (; g_dial_ai; g_dial_ai = g_dial_ai->ai_next) {
    int sockfd = socket(g_dial_ai->ai_family, g_dial_ai->ai_socktype, g_dial_ai->ai_protocol);
    if (sockfd < 0) continue;
    g_dial_flags = fcntl(sockfd, F_GETFL, 0);
    if (g_dial_flags < 0 || fcntl(sockfd, F_SETFL, g_dial_flags | O_NONBLOCK) < 0) {
      close(sockfd);
      continue;
    }
    if (connect(sockfd, g_dial_ai->ai_addr, g_dial_ai->ai_addrlen) == 0) {
      hub_dial_up(state, sockfd);
      return;
    }
    if (errno == EINPROGRESS) {
      state->hub_fd = sockfd;
      g_dial_started = time(NULL);
      return;
    }
    close(sockfd);
  }
  log_message(L_INFO, state, "[HUB] Failed to connect to %s\n", g_dial_hub);
  hub_dial_free();
  state->hub_connecting = false;
  hub_attempt_failed(state);
}

/* The address in flight failed or timed out: on to the next. */
static void hub_dial_failed(bot_state_t *state) {
  close(state->hub_fd);
  state->hub_fd = -1;
  if (g_dial_ai) g_dial_ai = g_dial_ai->ai_next;
  hub_dial_next(state);
}

/* The main loop saw the dial's socket writable: the connect is done. */
void hub_client_dial_ready(bot_state_t *state) {
  if (state->hub_fd == -1 || state->hub_connected || !g_dial_ai) return;
  int err = 0;
  socklen_t el = sizeof(err);
  if (getsockopt(state->hub_fd, SOL_SOCKET, SO_ERROR, &err, &el) != 0) err = errno;
  if (err == 0)
    hub_dial_up(state, state->hub_fd);
  else
    hub_dial_failed(state);
}

/* Copy the raw key halves from the pre-decoded, mlock'd hub_key_raw buffer.
 * Avoids repeated base64 decoding and keeps the key out of new heap regions.
 * This is the bot's single identity key: hub handshake, ~A2/~A2K admin
 * transport and ~B2 bot-to-bot all use it.  Callers wipe the outputs. */
bool bot_key_decode(bot_state_t *state, unsigned char ed_priv[32],
                    unsigned char x_priv[32]) {
  /* Zero check: if hub_key_raw was never populated, fall back to base64 decode
   * (handles the first handshake before a config reload sets hub_key_raw). */
  bool raw_set = false;
  for (int i = 0; i < HUB_KEY_RAW_LEN; i++) {
    if (state->hub_key_raw[i]) { raw_set = true; break; }
  }
  if (raw_set) {
    memcpy(ed_priv, state->hub_key_raw,      32);
    memcpy(x_priv,  state->hub_key_raw + 32, 32);
    return true;
  }
  /* Fallback: first-run wizard path where config hasn't been saved yet. */
  int dec_len = 0;
  unsigned char *dec = base64_decode(state->hub_key, &dec_len);
  if (!dec || dec_len != HUB_KEY_RAW_LEN) {
    log_message(L_INFO, state, "[HUB] hub_key is not a valid 64-byte Curve25519 key\n");
    /* the decoded length (base64_decode allocates strlen(input)) */
    if (dec) { if (dec_len > 0) secure_wipe(dec, (size_t)dec_len); free(dec); }
    return false;
  }
  memcpy(ed_priv, dec,      32);
  memcpy(x_priv,  dec + 32, 32);
  /* Cache into hub_key_raw for subsequent calls. */
  memcpy(state->hub_key_raw, dec, HUB_KEY_RAW_LEN);
  secure_wipe(dec, HUB_KEY_RAW_LEN);
  free(dec);
  return true;
}

bool bot_self_pub_refresh(bot_state_t *state) {
  unsigned char priv[HUB_KEY_RAW_LEN];
  state->self_pub_set = false;
  memset(state->self_pub, 0, sizeof(state->self_pub));
  if (state->hub_key[0] == '\0') {
    bool raw_set = false;
    for (int i = 0; i < HUB_KEY_RAW_LEN; i++)
      if (state->hub_key_raw[i]) { raw_set = true; break; }
    if (!raw_set) return false;
  }
  if (!bot_key_decode(state, priv, priv + 32)) return false;
  state->self_pub_set = crypto_combined_pub_from_priv(priv, state->self_pub);
  secure_wipe(priv, sizeof(priv));
  return state->self_pub_set;
}

/* ---- 2.5.7 rekey confirmation (review 2026-12-13 CM-4) ------------------
 * A rekey on a 2.5.7 hub link keeps the new key pending (kn|) until the
 * hub's CMD_REKEY_ACK says it stores its public half; only then does the bot
 * sign with it.  A link lost before the answer is settled at the next login:
 * the current key first; if a hub refuses it, the pending key once (the hub
 * took it and the answer was lost); if a hub takes the current key, the
 * pending one is pushed again (REKEY_PUSH_MAX in all), then withdrawn by
 * pushing the current key back.  Both keys are this bot's own; a hub accepts
 * only the one it stores. */

/* rekey_pub = base64 of the pending key's public half. */
bool hub_client_rekey_pub_set(bot_state_t *state) {
  unsigned char pub[HUB_KEY_RAW_LEN];
  state->rekey_pub[0] = '\0';
  if (!crypto_combined_pub_from_priv(state->hub_key_pending_raw, pub)) return false;
  char *b64 = base64_encode(pub, HUB_KEY_RAW_LEN);
  secure_wipe(pub, sizeof(pub));
  if (!b64) return false;
  bool ok = strlen(b64) < sizeof(state->rekey_pub);
  if (ok) usnprintf(state->rekey_pub, sizeof(state->rekey_pub), "%s", b64);
  free(b64);
  return ok;
}

void hub_client_rekey_clear(bot_state_t *state) {
  secure_wipe(state->hub_key_pending, sizeof(state->hub_key_pending));
  secure_wipe(state->hub_key_pending_raw, sizeof(state->hub_key_pending_raw));
  state->rekey_pub[0] = '\0';
  state->rekey_sent_at = 0;
  state->rekey_pushes = 0;
  state->rekey_use_pending = state->rekey_pending_tried = false;
}

/* The admin who asked hears the outcome (one line; nothing when IRC is down). */
static void rekey_tell(bot_state_t *state, const char *msg) {
  if (state->rekey_nick[0] && state->server_fd != -1)
    irc_printf(state, "PRIVMSG %s :%s\r\n", state->rekey_nick, msg);
}

/* The hub stores the pending key: it becomes the bot's key. */
static void rekey_promote(bot_state_t *state, const char *how) {
  OPENSSL_cleanse(state->hub_key_raw, sizeof(state->hub_key_raw));
  memcpy(state->hub_key_raw, state->hub_key_pending_raw, HUB_KEY_RAW_LEN);
  secure_wipe(state->hub_key, sizeof(state->hub_key));
  usnprintf(state->hub_key, sizeof(state->hub_key), "%s", state->hub_key_pending);
  hub_client_rekey_clear(state);
  bot_self_pub_refresh(state);
  bool saved = config_write_with_state_pass(state);
  log_message(L_INFO, state, "[HUB] Rekey confirmed (%s): the new key is in use%s\n", how,
              saved ? "" : "; WARNING: it could not be saved to the config file");
  rekey_tell(state, saved ? "Rekey confirmed by the hub: the new key is in use."
                          : "Rekey confirmed by the hub, but the new key could NOT be "
                            "saved to the config file; fix the disk problem.");
  state->rekey_nick[0] = '\0';
}

/* Push the pending key's public half under the current session. */
static bool rekey_push(bot_state_t *state) {
  if (!hub_client_push_delta(state, "pub", state->rekey_pub, time(NULL))) return false;
  state->rekey_sent_at = time(NULL);
  state->rekey_pushes++;
  return true;
}

/* Give the pending key up: the current key goes back to the hub (a hub that
 * took the pending one is put back), then the pending key is wiped. */
static void rekey_withdraw(bot_state_t *state, const char *why) {
  if (state->self_pub_set && state->hub_authenticated) {
    char *b64 = base64_encode(state->self_pub, HUB_KEY_RAW_LEN);
    if (b64) {
      hub_client_push_delta(state, "pub", b64, time(NULL));
      free(b64);
    }
  }
  hub_client_rekey_clear(state);
  config_write_with_state_pass(state);
  log_message(L_INFO, state, "[HUB] Rekey withdrawn (%s): the current key stays\n", why);
  char msg[256];
  usnprintf(msg, sizeof(msg), "Rekey NOT done (%s); the current key stays. Run rekey again.", why);
  rekey_tell(state, msg);
  state->rekey_nick[0] = '\0';
}

bool hub_client_link_takes_rekey_ack(const bot_state_t *state) {
  int ix = state->hub_dial_idx;
  return state->hub_authenticated && ix >= 0 && ix < state->hub_count && ix < MAX_HUBS &&
         state->hubs[ix].auth_mode == HUB_AUTHMODE_V2;
}

int hub_client_rekey_start(bot_state_t *state, const char *nick) {
  if (state->hub_key_pending[0]) return REKEY_BUSY;
  unsigned char priv[HUB_KEY_RAW_LEN], pub[HUB_KEY_RAW_LEN];
  if (!crypto_generate_combined_keypair(priv, pub)) return REKEY_FAILED;
  secure_wipe(pub, sizeof(pub));
  char *b64 = base64_encode(priv, HUB_KEY_RAW_LEN);
  if (!b64 || strlen(b64) >= sizeof(state->hub_key_pending)) {
    if (b64) { secure_wipe(b64, strlen(b64)); free(b64); }
    secure_wipe(priv, sizeof(priv));
    return REKEY_FAILED;
  }
  usnprintf(state->hub_key_pending, sizeof(state->hub_key_pending), "%s", b64);
  memcpy(state->hub_key_pending_raw, priv, HUB_KEY_RAW_LEN);
  secure_wipe(b64, strlen(b64));
  free(b64);
  secure_wipe(priv, sizeof(priv));
  /* on disk before the hub can store it: a crash after the push still has
   * the key the hub may hold */
  if (!hub_client_rekey_pub_set(state) || !config_write_with_state_pass(state)) {
    hub_client_rekey_clear(state);
    config_write_with_state_pass(state);
    return REKEY_NOSAVE;
  }
  usnprintf(state->rekey_nick, sizeof(state->rekey_nick), "%s", nick ? nick : "");
  if (!rekey_push(state)) {
    hub_client_rekey_clear(state);
    config_write_with_state_pass(state);
    state->rekey_nick[0] = '\0';
    return REKEY_NOPUSH;
  }
  log_message(L_INFO, state, "[HUB] Rekey: new public key sent to hub %s; waiting for its "
              "confirmation\n", state->current_hub);
  return REKEY_SENT;
}

/* CMD_REKEY_ACK "ok|<pub>" / "no|<pub>". */
static void rekey_ack(bot_state_t *state, const char *payload) {
  bool ok = strncmp(payload, "ok|", 3) == 0;
  if ((!ok && strncmp(payload, "no|", 3) != 0) || !state->hub_key_pending[0] ||
      strcmp(payload + 3, state->rekey_pub) != 0) {
    log_message(L_DEBUG, state, "[DEBUG] [HUB] Rekey answer for no pending key: ignored\n");
    return;
  }
  if (ok) rekey_promote(state, "the hub stores it");
  else rekey_withdraw(state, "the hub refused the new key; config frozen by an upgrade run?");
}

/* The hub closed the link after our signature, before its ACK: it refused
 * the key we signed with. */
static void rekey_login_refused(bot_state_t *state) {
  if (!state->hub_key_pending[0]) return;
  int ix = state->hub_dial_idx;
  const char *addr = ix >= 0 && ix < state->hub_count ? state->hubs[ix].addr : "?";
  if (state->rekey_use_pending) {
    state->rekey_use_pending = false;
    state->rekey_pending_tried = true;
    log_message(L_INFO, state, "[HUB] Warning: hub %s refused the unconfirmed new key as "
                "well: back to the current key\n", addr);
  } else if (!state->rekey_pending_tried) {
    state->rekey_use_pending = true;
    if (ix >= 0 && ix < state->hub_count && ix < MAX_HUBS) {
      state->hub_tried &= ~(1u << ix);
      state->hub_move_to = ix + 1; /* the same hub, next */
    }
    log_message(L_INFO, state, "[HUB] Hub %s refused our key while a rekey is unconfirmed: "
                "the next login to it tries the new key\n", addr);
  }
}

/* Authenticated: settle a pending rekey. */
static void rekey_login_ok(bot_state_t *state) {
  if (!state->hub_key_pending[0]) return;
  if (state->rekey_use_pending) {
    rekey_promote(state, "the hub took it at login");
    return;
  }
  state->rekey_pending_tried = false;
  if (!hub_client_link_takes_rekey_ack(state)) return; /* a 2.5.6 hub: wait for a 2.5.7 one */
  if (state->rekey_pushes < REKEY_PUSH_MAX && rekey_push(state)) {
    log_message(L_INFO, state, "[HUB] Hub %s holds our current key: the unconfirmed new key "
                "is sent again\n", state->current_hub);
    return;
  }
  rekey_withdraw(state, "no confirmation from the hub");
}

/* No answer within REKEY_ACK_WAIT: the link is dropped and the next login
 * settles it.  True = dropped. */
static bool rekey_ack_overdue(bot_state_t *state, time_t now) {
  if (!state->rekey_sent_at || now - state->rekey_sent_at < REKEY_ACK_WAIT) return false;
  state->rekey_sent_at = 0;
  log_message(L_INFO, state, "[HUB] Warning: hub %s did not answer the rekey in %d s: "
              "dropping the link to settle it at the next login\n", state->current_hub,
              REKEY_ACK_WAIT);
  hub_client_disconnect(state);
  return true;
}

/* The key the handshake signs and derives with: the pending one for the one
 * login try after a refusal, else the bot's key. */
static bool hub_auth_key_decode(bot_state_t *state, unsigned char ed_priv[32],
                                unsigned char x_priv[32]) {
  if (state->rekey_use_pending && state->hub_key_pending[0]) {
    memcpy(ed_priv, state->hub_key_pending_raw, 32);
    memcpy(x_priv, state->hub_key_pending_raw + 32, 32);
    return true;
  }
  return bot_key_decode(state, ed_priv, x_priv);
}

/* Encrypt one [cmd][len][payload] frame under the hub session key and send
 * it, authenticated or not (CMD_BOT_RETIRE_ACK answers mid-handshake).
 * Returns false (after disconnecting on a send error) if it could not. */
/* Review 6: the AAD of frame number `ctr` sent with direction byte `dir`. */
static void link_aad(char dir, uint64_t ctr, unsigned char out[HUB_LINK_AAD_LEN]) {
  memcpy(out, "LNK1", 4);
  out[4] = (unsigned char)dir;
  for (int i = 0; i < 8; i++) out[5 + i] = (unsigned char)(ctr >> (56 - 8 * i));
}

/* Every frame to the hub after the handshake is sealed here, in the order it
 * goes out: a sequenced link counts them (review 6). */
static bool hub_seal_frame(bot_state_t *state, int cmd, const char *payload,
                           int pay_len) {
  if (state->hub_fd == -1) return false;
  if (pay_len < 0 || pay_len > MAX_BUFFER - 64) return false;
  unsigned char plain[MAX_BUFFER];
  plain[0] = (unsigned char)cmd;
  uint32_t inner_len = htonl((uint32_t)pay_len);
  memcpy(&plain[1], &inner_len, 4);
  if (pay_len) memcpy(&plain[5], payload, (size_t)pay_len);

  unsigned char cipher[MAX_BUFFER], tag[GCM_TAG_LEN];
  unsigned char aad[HUB_LINK_AAD_LEN];
  bool seq = state->hub_link_tx_seq;
  if (seq) link_aad('B', state->hub_link_tx_ctr, aad);
  int cipher_len = crypto_aes_gcm_encrypt_aad(
      plain, 5 + pay_len, seq ? aad : NULL, seq ? HUB_LINK_AAD_LEN : 0,
      state->hub_session_key, cipher + 4, tag);
  secure_wipe(plain, (size_t)(5 + pay_len));
  if (cipher_len <= 0) return false;
  if (seq)
    state->hub_link_tx_ctr++;
  else if (cmd == CMD_LINK_SEQ && pay_len == 2 && memcmp(payload, "go", 2) == 0)
    state->hub_link_tx_seq = true; /* every frame after our go */
  memcpy(cipher + 4 + cipher_len, tag, GCM_TAG_LEN);
  uint32_t net_len = htonl((uint32_t)(cipher_len + GCM_TAG_LEN));
  memcpy(cipher, &net_len, 4);
  int total = 4 + cipher_len + GCM_TAG_LEN;
  if (send(state->hub_fd, cipher, (size_t)total, 0) != total) {
    hub_client_disconnect(state);
    return false;
  }
  return true;
}

static bool hub_send_frame(bot_state_t *state, int cmd, const char *payload,
                           int pay_len) {
  if (!state->hub_authenticated) return false;
  return hub_seal_frame(state, cmd, payload, pay_len);
}

/* Overwrite a file with zeros, flush it and unlink it.  True when it is gone
 * (or never existed).  O_NOFOLLOW: a symlink planted in the bot's directory
 * never gets another file zeroed. */
static bool retire_wipe_file(const char *path) {
  int fd = open(path, O_WRONLY | O_NOFOLLOW | O_CLOEXEC);
  if (fd < 0) return errno == ENOENT || unlink(path) == 0 || errno == ENOENT;
  struct stat st;
  bool ok = fstat(fd, &st) == 0 && S_ISREG(st.st_mode);
  if (ok) {
    static const unsigned char zero[4096];
    off_t left = st.st_size;
    while (ok && left > 0) {
      size_t n = left > (off_t)sizeof(zero) ? sizeof(zero) : (size_t)left;
      ssize_t w = write(fd, zero, n);
      if (w <= 0) ok = false;
      else left -= w;
    }
    if (ok && fsync(fd) != 0) ok = false;
  }
  close(fd);
  if (unlink(path) != 0 && errno != ENOENT) ok = false;
  return ok;
}

/* CMD_BOT_RETIRE: this bot was deleted on the hub (bot del).  Wipe every
 * config file (keys, hubs, channels), tell the hub, leave IRC and exit.  A
 * cron restart then finds no config and stops at once. */
static void cfg_text_wipe(bot_state_t *state);

static void hub_client_retire(bot_state_t *state) {
  log_message(L_INFO, state, "[HUB] This bot was deleted on the hub: wiping its config "
                             "and exiting\n");
  state->retired = true;
  cfg_text_wipe(state);
  int cron = updater_cron_drop(state->executable_path);
  if (cron == 10)
    log_message(L_INFO, state, "[HUB] A hand-written crontab line still runs this binary\n");
  else if (cron != 0)
    log_message(L_INFO, state, "[HUB] Could not remove this bot's crontab lines\n");
  bool ok = retire_wipe_file(CONFIG_FILE);
  ok = retire_wipe_file(CONFIG_FILE ".tmp") && ok;
  ok = retire_wipe_file(CONFIG_FILE UPGRADE_PREV_SUFFIX) && ok;
  ok = retire_wipe_file(PASS_FILE) && ok;
  if (!ok)
    log_message(L_INFO, state, "[HUB] Could not wipe every config file; exiting anyway\n");
  hub_seal_frame(state, CMD_BOT_RETIRE_ACK, ok ? "1" : "0", 1);
  if (state->server_fd != -1) irc_printf(state, "QUIT :Removed from the botnet\r\n");
  state->status |= S_DIE;
  hub_client_disconnect(state);
}

/* Sign a domain-separated challenge with the Ed25519 private key.
 * v1 (legacy, nonce NULL): "irchub-bot-challenge-v1|UUID|" eph(32) challenge(32)
 * v2 (2.5.7, HC-1):        "irchub-bot-challenge-v2|UUID|" eph(32) challenge(32)
 *                          nonce(32)
 * sig_out is 64 bytes. */
static bool ed25519_sign_challenge(bot_state_t *state,
                                   const unsigned char *challenge,
                                   const unsigned char *hub_eph_pub,
                                   const unsigned char *nonce,
                                   unsigned char sig_out[64]) {
  unsigned char ed_priv[32], x_priv[32];
  if (!hub_auth_key_decode(state, ed_priv, x_priv)) return false;
  secure_wipe(x_priv, 32);

  EVP_PKEY *pk = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, ed_priv, 32);
  secure_wipe(ed_priv, 32);
  if (!pk) {
    log_message(L_INFO, state, "[HUB] Failed to load Ed25519 private key\n");
    return false;
  }

  /* Build: "irchub-bot-challenge-v{1,2}|UUID|" + hub_eph_pub(32) + challenge(32)
   * [+ nonce(32)] */
  size_t uuid_len = strlen(state->bot_uuid);
  size_t prefix_len = 24 + uuid_len + 1;  /* "irchub-bot-challenge-vN|" + uuid + "|" */
  size_t msg_len = prefix_len + 32 + 32 + (nonce ? BOT_AUTH_NONCE_LEN : 0);
  unsigned char *msg = malloc(msg_len);
  if (!msg) {
    EVP_PKEY_free(pk);
    log_message(L_INFO, state, "[HUB] OOM building challenge transcript\n");
    return false;
  }
  size_t off = 0;
  memcpy(msg + off, nonce ? "irchub-bot-challenge-v2|" : "irchub-bot-challenge-v1|", 24);
  off += 24;
  memcpy(msg + off, state->bot_uuid, uuid_len);       off += uuid_len;
  msg[off++] = '|';
  memcpy(msg + off, hub_eph_pub, 32);                 off += 32;
  memcpy(msg + off, challenge, 32);                   off += 32;
  if (nonce) memcpy(msg + off, nonce, BOT_AUTH_NONCE_LEN);

  EVP_MD_CTX *md = EVP_MD_CTX_new();
  bool ok = false;
  size_t siglen = 64;
  if (md && EVP_DigestSignInit(md, NULL, NULL, NULL, pk) == 1
         && EVP_DigestSign(md, sig_out, &siglen, msg, msg_len) == 1
         && siglen == 64)
    ok = true;
  if (md) EVP_MD_CTX_free(md);
  EVP_PKEY_free(pk);
  secure_wipe(msg, msg_len);
  free(msg);
  if (!ok) log_message(L_INFO, state, "[HUB] Ed25519 signing failed\n");
  return ok;
}

/* Derive session key: X25519(bot_x_priv, hub_eph_pub) → HKDF → session_key.
 * v1 (legacy, nonce NULL): salt = challenge, info "irchub-bot-session-v1|UUID"
 * v2 (2.5.7, HC-1):        salt = challenge || nonce,
 *                          info "irchub-bot-session-v2|UUID" */
static bool x25519_derive_session_key(bot_state_t *state,
                                      const unsigned char hub_eph_pub[32],
                                      const unsigned char challenge[32],
                                      const unsigned char *nonce,
                                      unsigned char session_key_out[32]) {
  unsigned char ed_priv[32], x_priv[32];
  if (!hub_auth_key_decode(state, ed_priv, x_priv)) return false;
  secure_wipe(ed_priv, 32);

  // X25519 ECDH (rejects a low-order hub_eph_pub)
  unsigned char shared[32];
  bool ok = crypto_x25519_derive(x_priv, hub_eph_pub, shared);
  secure_wipe(x_priv, 32);
  if (!ok) {
    log_message(L_INFO, state, "[HUB] X25519 derive failed\n");
    return false;
  }

  unsigned char info[96];
  int info_len = usnprintf((char *)info, sizeof(info), "irchub-bot-session-v%d|%s",
                           nonce ? 2 : 1, state->bot_uuid);
  unsigned char salt[32 + BOT_AUTH_NONCE_LEN];
  size_t salt_len = 32;
  memcpy(salt, challenge, 32);
  if (nonce) {
    memcpy(salt + 32, nonce, BOT_AUTH_NONCE_LEN);
    salt_len += BOT_AUTH_NONCE_LEN;
  }
  int rc = (info_len > 0 && info_len < (int)sizeof(info))
               ? crypto_hkdf_sha256(shared, 32, salt, salt_len, info, (size_t)info_len,
                                    session_key_out, 32)
               : -1;
  secure_wipe(shared, 32);
  secure_wipe(salt, sizeof(salt));
  if (rc != 0) {
    log_message(L_INFO, state, "[HUB] HKDF failed\n");
    return false;
  }
  return true;
}

/* 2.5.7 (HC-1): the hub closed the link after our first frame and before any
 * answer.  For the v2 frame that is what a 2.5.6 hub does: it is dialed with
 * the legacy frame next (once, this round). */
static void hub_auth_dropped(bot_state_t *state, int idx) {
  if (idx < 0 || idx >= state->hub_count || idx >= MAX_HUBS || !g_auth_v2) return;
  hub_entry_t *he = &state->hubs[idx];
  he->auth_mode = HUB_AUTHMODE_LEGACY_TRY;
  state->hub_tried &= ~(1u << idx); /* the legacy try belongs to this round */
  if (!he->fallback_logged) {
    he->fallback_logged = true;
    log_message(L_INFO, state,
                "[HUB] Hub %s dropped the v2 handshake frame (a 2.5.6 hub?): the next "
                "dial to it uses the legacy frame\n", he->addr);
  }
}

void hub_client_disconnect(bot_state_t *state) {
  bool was_up = state->hub_authenticated;
  bool was_dialing = state->hub_fd != -1 || state->hub_connecting;
  bool was_stable = was_up && state->hub_connect_time > 0 &&
                    time(NULL) - state->hub_connect_time >= LINK_STABLE_SECS;
  if (auth_state == HUB_AUTH_SENT_UUID && g_auth_closed && !g_auth_answered)
    hub_auth_dropped(state, state->hub_dial_idx);
  if (was_up && !g_auth_v2) {
    /* 2026-12-23 #2: a legacy link ended; the hub may be 2.5.7 by now.  The
     * next dial uses v2 again: a real 2.5.6 hub drops that frame once
     * (hub_auth_dropped -> one legacy try), so it costs one extra attempt per
     * link and never loops. */
    int lx = state->hub_dial_idx;
    if (lx >= 0 && lx < state->hub_count && lx < MAX_HUBS &&
        state->hubs[lx].auth_mode == HUB_AUTHMODE_LEGACY)
      state->hubs[lx].auth_mode = HUB_AUTHMODE_V2;
  }
  if (auth_state == HUB_AUTH_SENT_SIGNATURE && g_auth_closed && !state->hub_authenticated)
    rekey_login_refused(state);
  state->rekey_sent_at = 0; /* an answer on this link is no longer coming */
  hub_auth_nonce_wipe();
  g_auth_v2 = g_auth_answered = g_auth_closed = false;
  if (state->hub_fd != -1) {
    shutdown(state->hub_fd, SHUT_RDWR);
    close(state->hub_fd);
    state->hub_fd = -1;
  }
  state->hub_connected = false;
  state->hub_authenticated = false;
  state->hub_connecting = false;
  state->net_held = false;      /* CMD_NET_HELD is this link's word only */
  state->pool_hub_seen = false; /* the next hub proves it keeps a pool afresh */
  join_gate_hub_down(state);     /* hm| is this link's word only */
  chan_state_hub_down(state);    /* the next hub link gets the list afresh */
  state->irc_link_sent[0] = '\0'; /* ...and gets the IRC link state again */
  tls_report_hub_down();         /* ...and the certificate check of that link */
  state->hub_connect_time = 0;
  auth_state = HUB_AUTH_NONE;
  hub_rx_reset();
  hub_dial_free();
  secure_wipe(state->hub_session_key, 32);
  cfg_text_wipe(state); /* the next hub sends a full config first */
  state->cfg_pull_at = 0;
  state->hub_link_offered = state->hub_link_tx_seq = state->hub_link_rx_seq = false;
  state->hub_link_tx_ctr = state->hub_link_rx_ctr = 0;
  state->current_hub[0] = '\0'; // Clear current hub tracking
  state->last_hub_connect_attempt = time(NULL);
  state->hub_cfg_synced = false;
  if (was_stable) {
    /* A link that worked and dropped (the hub restarting, most often): a
     * different hub next, after a short spread so bots do not all redial in
     * the same second; a lone hub is tried again. */
    state->hub_tried = state->hub_dial_idx >= 0 ? 1u << state->hub_dial_idx : 0;
    state->hub_rounds_failed = 0;
    state->hub_retry_delay = rand() % HUB_DROP_JITTER;
  } else if (was_up) {
    /* Up for less than LINK_STABLE_SECS: no forgiveness, a failed attempt. */
    state->hub_tried |= state->hub_dial_idx >= 0 ? 1u << state->hub_dial_idx : 0;
    hub_attempt_failed(state);
  } else if (was_dialing) {
    hub_attempt_failed(state); /* refused, timed out or dropped in the handshake */
  }
  state->hub_dial_idx = -1;
  last_pong_sent = 0;
  /* The tree came from the hub we just lost; keep the rows so 'bots' can
   * still answer, but clear the presence we believe the hub holds so the next
   * authentication re-reports unconditionally. */
  state->presence_server[0] = '\0';
  state->last_presence_sent = 0;
}

bool hub_client_awaiting_challenge(void) { return auth_state == HUB_AUTH_SENT_UUID; }

/* Bytes from the hub not read yet.  The handshake timeout leaves such a link
 * alone: a blocking IRC connect can hold the loop past HUB_AUTH_TIMEOUT while
 * the hub's challenge sits in the socket. */
bool hub_client_data_waiting(bot_state_t *state) {
  if (state->hub_fd == -1) return false;
  /* A whole frame read but not handled yet; part of one only waits for the
   * rest, and a hub that never sends it is what the timeout is for. */
  if (g_hub_rx_len >= 4) {
    uint32_t nl;
    memcpy(&nl, g_hub_rx, 4);
    if (g_hub_rx_len - 4 >= ntohl(nl)) return true;
  }
  char b;
  return recv(state->hub_fd, &b, 1, MSG_PEEK | MSG_DONTWAIT) > 0;
}

/* 2.5.7 (HC-5): LINK_SEQ_DEADLINE after authentication the link must have
 * seen the hub's "offer" and the hub's "go" for ours; a link that has not is
 * dropped (a stripped offer or go would leave it unsequenced).  True = it was
 * dropped. */
static bool hub_link_seq_overdue(bot_state_t *state, time_t now) {
  if (!state->hub_authenticated || state->hub_connect_time <= 0) return false;
  if (state->hub_link_offered && state->hub_link_rx_seq) return false;
  if (now - state->hub_connect_time < LINK_SEQ_DEADLINE) return false;
  log_message(L_INFO, state,
              "[HUB] Warning: hub %s did not finish the sequenced link framing in %d s "
              "(its offer %s, its go %s): dropping the link\n", state->current_hub,
              LINK_SEQ_DEADLINE, state->hub_link_offered ? "seen" : "missing",
              state->hub_link_rx_seq ? "seen" : "missing");
  hub_client_disconnect(state);
  return true;
}

static void chan_event_flush_summary(bot_state_t *state, time_t now);

void hub_client_heartbeat(bot_state_t *state) {
  if (state->hub_count == 0 || !state->hub_connected ||
      !state->hub_authenticated || state->hub_fd == -1)
    return;
  time_t now = time(NULL);
  if (hub_link_seq_overdue(state, now)) return;
  if (rekey_ack_overdue(state, now)) return;
  /* Presence is cheap and self-throttling, so it rides the same tick as the
   * keepalive rather than needing a timer of its own. */
  hub_client_send_presence(state, false);
  chan_event_flush_summary(state, now); /* D42 summary of a quiet bot (O1) */
  if (now - state->last_hub_ping_time < 30)
    return;
  state->last_hub_ping_time = now;
  hub_seal_frame(state, CMD_PING, NULL, 0);
}

void hub_client_sync_hostmask(bot_state_t *state) {
  if (state->actual_hostname[0] == '\0') return;
  if (state->hub_count == 0 || state->hub_fd == -1 ||
      !state->hub_authenticated) return;
  /* 2.5.5 F1: a server that has not passed the NETWORK= check could hand us
   * any mask (a relay's), and the mesh would trust it for us. */
  if (!netcheck_passed(state)) {
    state->own_mask_held = true;
    log_message(L_DEBUG, state, "[DEBUG] Hostmask %s held until the network check passes\n",
                state->actual_hostname);
    return;
  }
  state->own_mask_held = false;
  log_message(L_DEBUG, state, "[DEBUG] Syncing hostmask via delta: %s\n",
              state->actual_hostname);
  hub_client_push_delta(state, "h", state->actual_hostname,
                        state->actual_hostname_ts);
}

/* The statics of the hub dial and pong pacing, moved with the rest by bot_clock_rebase. */
void hub_client_clock_shift(long long d, time_t now) {
  if (g_dial_started > 0) g_dial_started = g_dial_started + (time_t)d < 1 ? 1 : g_dial_started + (time_t)d;
  if (g_dial_rid_started > 0) g_dial_rid_started = g_dial_rid_started + (time_t)d < 1 ? 1 : g_dial_rid_started + (time_t)d;
  if (last_pong_sent > 0) last_pong_sent = last_pong_sent + (time_t)d < 1 ? 1 : last_pong_sent + (time_t)d;
  if (g_dial_started > now) g_dial_started = now;
  if (g_dial_rid_started > now) g_dial_rid_started = now;
  if (last_pong_sent > now) last_pong_sent = now;
}

/* Phase 4 (presence v2 J): the bot's link-order counter.  Read from
 * LINK_ORD_FILE, and bumped+persisted once per hub link (hub_client_link_ord_bump),
 * so a bot that moves hubs carries a strictly larger value to its new hub than
 * the stale one its old hub still gossips.  Persisted so a restart (also a new
 * link) keeps climbing and never loses to a sighting that predates it. */
static uint64_t hub_client_link_ord_read(bot_state_t *state) {
  const char *path = LINK_ORD_FILE;
  FILE *f = fopen(path, "r");
  if (!f && errno == ENOENT) f = fopen(path = LINK_ORD_FILE_OLD, "r"); /* pre-2.5.6 name */
  if (!f) return 0;
  char buf[32] = "";
  bool got = fgets(buf, sizeof(buf), f) != NULL;
  fclose(f);
  buf[strcspn(buf, "\r\n")] = '\0';
  char *end = NULL;
  errno = 0;
  unsigned long long v = strtoull(buf, &end, 10);
  if (!got || errno || !end || *end || end == buf) {
    /* Restarting from 1 loses moved-bot ordering until it climbs past the
     * old value; the hubs' clocks decide meanwhile. */
    log_message(L_INFO, state, "[HUB] %s unreadable: link-order counter restarts\n", path);
    return 0;
  }
  return (uint64_t)v;
}

static void hub_client_link_ord_bump(bot_state_t *state) {
  /* Above both the file and this process's own value, so a counter that could
   * not be saved still rises for this process. */
  uint64_t v = hub_client_link_ord_read(state);
  if (state->link_ord > v) v = state->link_ord;
  v++;
  char tmp[64], buf[32];
  usnprintf(tmp, sizeof(tmp), "%s.tmp", LINK_ORD_FILE);
  int n = usnprintf(buf, sizeof(buf), "%llu\n", (unsigned long long)v);
  int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
  if (fd < 0 && errno == EEXIST) {
    /* a stale or planted tmp: drop it (unlink never follows) and recreate */
    (void)unlink(tmp);
    fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
  }
  bool ok = fd >= 0;
  if (ok) {
    ok = write(fd, buf, (size_t)n) == (ssize_t)n && fsync(fd) == 0;
    ok = close(fd) == 0 && ok;
  }
  if (ok) ok = rename(tmp, LINK_ORD_FILE) == 0;
  if (ok) {
    (void)fsync_parent(LINK_ORD_FILE);
    (void)remove(LINK_ORD_FILE_OLD); /* carried over: the old name goes */
  }
  if (!ok) {
    /* The worst case is a restart that reuses a value, which the clock
     * fallback then settles. */
    log_message(L_INFO, state, "[HUB] cannot write %s: %s\n", LINK_ORD_FILE,
                strerror(errno));
    unlink(tmp);
  }
  state->link_ord = v;
}

/* Tell the hub what we are running: version, the IRC server we are actually
 * on, and when this process started.  Volatile on both sides -- it feeds the
 * 'bots' tree and nothing else, and is never written to either config.
 *
 * Sent when it changes (a jump to another server, a reconnect) and refreshed
 * on a slow timer so a hub that restarted relearns us without waiting for the
 * bot to do anything.  force re-sends even when nothing changed. */
void hub_client_send_presence(bot_state_t *state, bool force) {
  if (state->hub_count == 0 || state->hub_fd == -1 ||
      !state->hub_authenticated) return;

  /* Prefer the server name the link actually reported over the configured
   * entry: after a redirect they differ, and the tree should show the truth. */
  char server[TREE_SERVER_MAX + 1] = "";
  if (state->status & S_CONNECTED) {
    /* irc_server_idx is the live link; current_server_index is the
     * rotation's next slot (one past it once dialed) */
    const char *cfg = (state->irc_server_idx >= 0 && state->irc_server_idx < state->server_count)
                          ? state->server_list[state->irc_server_idx]
                          : NULL;
    /* Explicit precision: a server name longer than the presence field is
     * truncated on purpose, not an oversight. */
    /* BA-4: only a host name goes into the '|' frame; the IRC server's own
     * text could carry a '|' and shift the fields after it */
    if (state->actual_server_name[0] && server_name_ok(state->actual_server_name))
      usnprintf(server, sizeof(server), "%.*s", (int)sizeof(server) - 1,
               state->actual_server_name);
    else if (cfg)
      usnprintf(server, sizeof(server), "%.*s", (int)sizeof(server) - 1, cfg);
  }

  time_t now = time(NULL);
  bool changed = strcmp(server, state->presence_server) != 0;
  if (!force && !changed && state->last_presence_sent &&
      now - state->last_presence_sent < BOT_PRESENCE_REPORT_INTERVAL)
    return;

  /* The variant rides last: a hub that predates it reads the start time
   * with atoll(), which stops at the '|', so older hubs are unaffected. */
  char payload[TREE_VERSION_MAX + TREE_SERVER_MAX + TREE_VARIANT_MAX + 128];
  int pay_len = usnprintf(payload, sizeof(payload), "%s|%s|%lld|%s|%s|%llu",
                         BOT_VERSION, server, (long long)state->bot_start_time,
                         BOT_UPDATE_VARIANT, updater_cron_status(),
                         (unsigned long long)state->link_ord);
  if (pay_len <= 0 || pay_len >= (int)sizeof(payload)) return;

  if (hub_send_frame(state, CMD_BOT_PRESENCE, payload, pay_len)) {
    usnprintf(state->presence_server, sizeof(state->presence_server), "%s",
             server);
    state->last_presence_sent = now;
    if (changed)
      log_message(L_DEBUG, state, "[HUB] Presence: %s on %s\n", BOT_VERSION,
                  server[0] ? server : "(no server)");
  }
}

/* ---- Network upgrade (hub-orchestrated rolling upgrade) ------------------
 * The bot is a follower here.  It answers CMD_UPGRADE_PREPARE with what it is
 * and whether it could take the target build, touches nothing until
 * CMD_UPGRADE_COMMIT names the same upgrade, and restores the retained build
 * on CMD_UPGRADE_ABORT.  None of this is reachable from IRC or DCC: the
 * frames only arrive on the authenticated hub link, which is the whole point
 * of the standalone-only gate on the 'update' command. */

/* Copy src into a '|'-free, control-byte-free field.  Reasons carry text that
 * originated in a manifest, and the wire format splits on '|'. */
static void upgrade_field(char *dst, size_t dst_size, const char *src) {
  if (!dst || dst_size == 0) return;
  size_t o = 0;
  for (const char *p = src ? src : ""; *p && o + 1 < dst_size; p++) {
    unsigned char c = (unsigned char)*p;
    if (c == '|') c = '/';
    if (c < 0x20 || c == 0x7f) c = ' ';
    dst[o++] = (char)c;
  }
  dst[o] = '\0';
}

/* id|uuid|cur_ver|variant|arch|libc|ready|reason */
/* id|uuid|phase|code|note */
static bool hub_client_send_upgrade_progress(bot_state_t *state, const char *id,
                                             const char *status) {
  char payload[MAX_BUFFER / 8];
  int n = usnprintf(payload, sizeof(payload), "%s|%s|%s", id, state->bot_uuid, status);
  return n > 0 && n < (int)sizeof(payload) && hub_send_frame(state, CMD_UPGRADE_PROGRESS, payload, n);
}

static void hub_client_commit_now(bot_state_t *state, const char *id, const char *ver,
                                  const char *variant);

static void hub_client_stage_report(bot_state_t *state) {
  char id[64], status[256];
  if (!updater_stage_tick(id, sizeof(id), status, sizeof(status))) return;
  /* No link: keep it owed, so the hub hears it once the link is back. */
  if (!state->hub_authenticated) {
    updater_stage_unsaid();
    return;
  }
  /* A build staged after another failed says so at INFO: the operator should
   * know this host could not take its first choice. */
  bool fell_back = strncmp(status, "staged|", 7) == 0 && strstr(status, "; the ") != NULL;
  log_message(fell_back ? L_INFO : L_DEBUG, state, "[UPGRADE] Stage of %s: %s\n", id, status);
  if (!hub_client_send_upgrade_progress(state, id, status)) updater_stage_unsaid();
}

void hub_client_stage_tick(bot_state_t *state) {
  /* the stage's own report first: the hub hears "staged" or "failed" before
   * the commit's outcome */
  hub_client_stage_report(state);
  if (!state->upgrade_commit_wait[0]) return;
  if (strcmp(state->upgrade_id, state->upgrade_commit_wait) != 0) {
    state->upgrade_commit_wait[0] = '\0'; /* aborted or replaced meanwhile */
    return;
  }
  char code[16], note[192], id[64];
  int st = updater_stage_state(state->upgrade_commit_wait, state->upgrade_target, code, sizeof(code),
                               note, sizeof(note));
  if (st == 0) return;
  usnprintf(id, sizeof(id), "%s", state->upgrade_commit_wait);
  state->upgrade_commit_wait[0] = '\0';
  if (st > 0) {
    hub_client_commit_now(state, id, state->upgrade_target, state->upgrade_variant);
    return;
  }
  char why[sizeof(code) + 8 + sizeof(note)];
  usnprintf(why, sizeof(why), "stage %s: %s", code, note);
  log_message(L_INFO, state, "[UPGRADE] Commit %s refused: %s\n", id, why);
  /* a signature or hash that does not hold is the release's fault: the run
   * must stop, as at COMMIT */
  bool integrity = strcmp(code, "sig") == 0 || strcmp(code, "hash") == 0;
  hub_client_send_upgrade_result(state, id, integrity ? "fail" : "skip", why);
  state->upgrade_id[0] = '\0';
}

static void hub_client_send_upgrade_ready(bot_state_t *state, const char *id,
                                          bool ready, const char *reason) {
  char arch[32], libc[16], clean_reason[192];
  updater_host_arch(arch, sizeof(arch));
  updater_host_libc(libc, sizeof(libc));
  upgrade_field(clean_reason, sizeof(clean_reason), reason);

  char payload[MAX_BUFFER / 8];
  int n = usnprintf(payload, sizeof(payload), "%s|%s|%s|%s|%s|%s|%d|%s", id,
                   state->bot_uuid, BOT_VERSION, updater_host_variant(), arch,
                   libc, ready ? 1 : 0, clean_reason);
  if (n <= 0 || n >= (int)sizeof(payload)) return;
  hub_send_frame(state, CMD_UPGRADE_READY, payload, n);
  log_message(L_INFO, state, "[UPGRADE] %s upgrade %s%s%s\n",
              ready ? "Ready for" : "Cannot take", id,
              clean_reason[0] ? ": " : "", clean_reason);
}

/* id|uuid|status|new_ver */
void hub_client_send_upgrade_result(bot_state_t *state, const char *id,
                                    const char *status, const char *detail) {
  char clean_detail[192];
  upgrade_field(clean_detail, sizeof(clean_detail), detail);
  char payload[MAX_BUFFER / 8];
  int n = usnprintf(payload, sizeof(payload), "%s|%s|%s|%s|%s", id,
                   state->bot_uuid, status, BOT_VERSION, clean_detail);
  if (n <= 0 || n >= (int)sizeof(payload)) return;
  hub_send_frame(state, CMD_UPGRADE_RESULT, payload, n);
}

/* Called once per authenticated link.  If this process is the product of a
 * hub-driven upgrade, the marker left behind by updater_hub_commit() says
 * which run it belongs to; report whether we came up on the version that run
 * was aiming at.  The hub also infers success from the presence frame, so a
 * lost RESULT costs nothing. */
void hub_client_report_upgrade_result(bot_state_t *state) {
  char id[64], want[64], want_variant[16], ops[UPGRADE_OPS_MAX];
  if (!updater_take_pending_upgrade(id, sizeof(id), want, sizeof(want),
                                    want_variant, sizeof(want_variant), ops,
                                    sizeof(ops)))
    return;
  bool ok = updater_version_cmp(BOT_VERSION, want) == 0 &&
            (!want_variant[0] ||
             strcmp(want_variant, updater_host_variant()) == 0);
  usnprintf(state->upgrade_installed_id, sizeof(state->upgrade_installed_id),
           "%s", id);
  char wanted[96];
  usnprintf(wanted, sizeof(wanted), "%s%s%s", want, want_variant[0] ? "/" : "",
           want_variant);
  log_message(L_INFO, state,
              "[UPGRADE] Restarted after %s: running %s/%s (wanted %s)\n", id,
              BOT_VERSION, updater_host_variant(), wanted);
  if (!ok) {
    char detail[192];
    if (!updater_failback_note(detail, sizeof(detail)))
      usnprintf(detail, sizeof(detail), "wanted %s", wanted);
    hub_client_send_upgrade_result(state, id, "version-mismatch", detail);
    return;
  }
  /* On the right build — but not "done" until back where it was: on IRC and
   * re-opped in every channel it held ops in before (the marker's ops line).
   * The hub refills its wave only on done, so reporting now would let the
   * next bot leave a channel before this one holds ops in it again. */
  usnprintf(state->upgrade_report_id, sizeof(state->upgrade_report_id), "%s", id);
  usnprintf(state->upgrade_report_ops, sizeof(state->upgrade_report_ops), "%s", ops);
  state->upgrade_report_since = time(NULL);
  log_message(L_INFO, state, "[UPGRADE] Reporting done once back%s%s\n",
              ops[0] ? " and re-opped in " : " on IRC", ops);
  hub_client_upgrade_report_tick(state);
}

/* The channels of `ops` (space-separated) this bot is not yet back in with
 * ops, written to `missing`; true when there are none.  Channels come and go
 * from the config between runs, so one no longer configured is not waited
 * for — it can never be joined. */
static bool upgrade_ops_back(const bot_state_t *state, const char *ops,
                             char *missing, size_t missing_size) {
  missing[0] = '\0';
  char work[UPGRADE_OPS_MAX];
  usnprintf(work, sizeof(work), "%s", ops);
  char *save = NULL;
  for (char *ch = strtok_r(work, " ", &save); ch; ch = strtok_r(NULL, " ", &save)) {
    const chan_t *c = state->chanlist;
    while (c && irc_casecmp(c->name, ch) != 0) c = c->next;
    if (!c) continue;
    if (c->status == C_IN && c->i_am_opped) continue;
    size_t ml = strlen(missing);
    usnprintf(missing + ml, missing_size - ml, "%s%s", ml ? " " : "", ch);
  }
  return missing[0] == '\0';
}

void hub_client_upgrade_report_tick(bot_state_t *state) {
  if (!state->upgrade_report_id[0] || !state->hub_authenticated) return;
  bool on_irc = (state->status & S_AUTHED) != 0;
  if (on_irc) updater_failback_confirm();
  char missing[UPGRADE_OPS_MAX];
  bool back = on_irc && upgrade_ops_back(state, state->upgrade_report_ops,
                                         missing, sizeof(missing));
  bool expired = time(NULL) - state->upgrade_report_since >= UPGRADE_OPS_WAIT;
  if (!back && !expired) return;
  char detail[UPGRADE_OPS_MAX + 64] = "";
  if (!back) {
    if (!on_irc)
      usnprintf(detail, sizeof(detail), "back; IRC not reconnected");
    else
      usnprintf(detail, sizeof(detail), "back; not re-opped in %s", missing);
  }
  log_message(L_INFO, state, "[UPGRADE] Reporting %s done%s%s\n",
              state->upgrade_report_id, detail[0] ? ": " : "", detail);
  hub_client_send_upgrade_result(state, state->upgrade_report_id, "ok", detail);
  state->upgrade_report_id[0] = '\0';
  state->upgrade_report_ops[0] = '\0';
}

/* id|target_ver|variant|kind|min_from|manifest_base — the hub is asking
 * whether we could move to target_ver.  Answer only; nothing is downloaded
 * and nothing on disk is touched until COMMIT. */
/* ==========================================================================
 * '|'-delimited wire fields
 *
 * sscanf's "%[^|]" cannot match an EMPTY field: the conversion fails there
 * and every field after it is left untouched.  An UPGRADE_PREPARE that names
 * neither a variant nor an artifact kind — "id|2.99.0|||*|file://…" — was
 * therefore read as two fields, silently dropping the manifest base and
 * sending the updater back to the compiled-in release URL.  These are the C
 * counterpart of split('|') in ircbot.rs, so both builds read a frame the
 * same way.
 * ========================================================================== */

/* Field `idx` of `s`, NUL-terminated into `dst`.  An over-long field is a
 * malformed frame, not something to truncate silently: false, `dst` empty. */
/* Send every pending activity report (auth_mark_used, chancfg_ban_mark_used)
 * to the hub, chunked
 * under MAX_BUFFER.  A record is cleared only once its frame went out; with
 * no hub link they wait for the next authentication. */
void hub_client_send_activity(bot_state_t *state) {
  if (!state->hub_authenticated || state->hub_fd == -1) return;
  const int cap = MAX_BUFFER - 64;
  char *buf = malloc((size_t)cap);
  if (!buf) return;
  const int nu = state->user_record_count, nm = state->mask_record_count;
  int len = 0, total = nu + nm + state->cfg_ban_count;
  int first = 0; /* first record index in the current chunk */
  for (int i = 0; i <= total; i++) {
    char line[3 * MAX_MASK_LEN + 3 * MAX_CHAN + 96]; /* escaped: ~3x per "|" */
    int w = 0;
    if (i < nu) {
      const user_record_t *u = &state->user_records[i];
      if (u->act_pending > 0)
        w = usnprintf(line, sizeof(line), "a|%s|%lld\n", u->uuid,
                     (long long)u->act_pending);
    } else if (i < nu + nm) {
      const mask_record_t *m = &state->mask_records[i - nu];
      if (m->act_pending > 0)
        w = usnprintf(line, sizeof(line), "m|%s|%s|%lld\n", m->uuid,
                     field_esc_tmp(m->mask), (long long)m->act_pending);
    } else if (i < total) {
      const cfg_ban_t *b = &state->cfg_bans[i - nu - nm];
      if (b->act_pending > 0)
        w = usnprintf(line, sizeof(line), "B|%s|%s|%lld\n", field_esc_tmp(b->chan),
                     field_esc_tmp(b->mask), (long long)b->act_pending);
    }
    if (w >= (int)sizeof(line)) w = 0;
    /* Flush when the chunk is full or at the end. */
    if (len > 0 && (i == total || len + w > cap)) {
      if (!hub_send_frame(state, CMD_ACTIVITY, buf, len)) break;
      for (int j = first; j < i; j++) {
        if (j < nu)
          state->user_records[j].act_pending = 0;
        else if (j < nu + nm)
          state->mask_records[j - nu].act_pending = 0;
        else
          state->cfg_bans[j - nu - nm].act_pending = 0;
      }
      len = 0;
    }
    if (len == 0) first = i;
    if (w > 0) {
      memcpy(buf + len, line, (size_t)w);
      len += w;
    }
  }
  free(buf);
}

bool hub_client_send_activity_query(bot_state_t *state, const char *payload) {
  return hub_send_frame(state, CMD_ACTIVITY_QUERY, payload,
                        (int)strlen(payload));
}

static bool wire_field(const char *s, int idx, char *dst, size_t cap) {
  if (!dst || cap == 0) return false;
  dst[0] = '\0';
  if (!s) return false;
  for (int i = 0; i < idx; i++) {
    const char *bar = strchr(s, '|');
    if (!bar) return false;
    s = bar + 1;
  }
  const char *bar = strchr(s, '|');
  size_t len = bar ? (size_t)(bar - s) : strcspn(s, "\r\n");
  if (len >= cap) return false;
  memcpy(dst, s, len);
  dst[len] = '\0';
  return true;
}

/* Field `idx` and everything after it, minus any trailing CR/LF: the last
 * field of a frame is free text and may itself contain '|'.  Display text is
 * clamped to the buffer rather than rejected. */
static bool wire_tail(const char *s, int idx, char *dst, size_t cap) {
  if (!dst || cap == 0) return false;
  dst[0] = '\0';
  if (!s) return false;
  for (int i = 0; i < idx; i++) {
    const char *bar = strchr(s, '|');
    if (!bar) return false;
    s = bar + 1;
  }
  size_t len = strcspn(s, "\r\n");
  if (len >= cap) len = cap - 1;
  memcpy(dst, s, len);
  dst[len] = '\0';
  return true;
}

static void hub_client_handle_upgrade_prepare(bot_state_t *state,
                                              const char *payload) {
  char id[64] = "", ver[64] = "", variant[8] = "", kind[8] = "";
  char min_from[64] = "";
  if (!wire_field(payload, 0, id, sizeof(id)) ||
      !wire_field(payload, 1, ver, sizeof(ver)) || !id[0] || !ver[0]) {
    log_message(L_INFO, state, "[UPGRADE] Malformed UPGRADE_PREPARE\n");
    return;
  }
  wire_field(payload, 2, variant, sizeof(variant));
  wire_field(payload, 3, kind, sizeof(kind));
  wire_field(payload, 4, min_from, sizeof(min_from));
  /* Field 5 once carried a release base and is ignored: this bot reads only
   * its own root, the one its pinned key verifies. */

  /* Everything COMMIT will need is checked now — including the signed
   * manifest for the wanted build — so a "ready" answer is one COMMIT can
   * keep. */
  char reason[320];
  bool ready = updater_hub_prepare_check(state, ver, variant, min_from, reason,
                                         sizeof(reason));
  if (ready) {
    /* Remember the plan: COMMIT repeats only the id and the version. */
    usnprintf(state->upgrade_id, sizeof(state->upgrade_id), "%s", id);
    usnprintf(state->upgrade_target, sizeof(state->upgrade_target), "%s", ver);
    usnprintf(state->upgrade_variant, sizeof(state->upgrade_variant), "%s",
             variant[0] ? variant : updater_host_variant());
    state->upgrade_prepared = time(NULL);
    state->upgrade_alive = state->upgrade_prepared;
    state->upgrade_link = state->link_ord;
  }
  (void)kind; /* the artifact kind is chosen from the manifest at COMMIT */
  hub_client_send_upgrade_ready(state, id, ready, reason);
  /* A frame an older hub drops: this bot can get a build ready before COMMIT. */
  if (ready) hub_client_send_upgrade_progress(state, id, "ready|");
}

/* id: get the build ready.  Only a run we said ready to. */
static void hub_client_handle_upgrade_stage(bot_state_t *state, const char *payload) {
  char id[64] = "";
  wire_field(payload, 0, id, sizeof(id));
  if (!id[0] || !state->upgrade_id[0] || strcmp(state->upgrade_id, id) != 0) return;
  /* A STAGE of the run this bot acknowledged is a sign of life of that run. */
  state->upgrade_alive = time(NULL);
  state->upgrade_link = state->link_ord;
  updater_stage_start(state->executable_path, id, state->upgrade_target, state->upgrade_variant);
}

/* id|target_ver|variant — go.  Only an id we acknowledged at PREPARE, and
 * only while that acknowledgement is still fresh, may commit. */
static void hub_client_handle_upgrade_commit(bot_state_t *state,
                                             const char *payload) {
  char id[64] = "", ver[64] = "", variant[8] = "";
  if (!wire_field(payload, 0, id, sizeof(id)) ||
      !wire_field(payload, 1, ver, sizeof(ver)) || !id[0] || !ver[0]) {
    log_message(L_INFO, state, "[UPGRADE] Malformed UPGRADE_COMMIT\n");
    return;
  }
  wire_field(payload, 2, variant, sizeof(variant));
  /* Every refusal here touched nothing, so it is answered "skip": this bot
   * stays healthy on its build and the driver takes it out of the run
   * instead of aborting everyone else's upgrade. */
  if (!state->upgrade_id[0] || strcmp(state->upgrade_id, id) != 0) {
    /* No run state (restarted since PREPARE?).  Already on that build means
     * the COMMIT's work is done. */
    bool there = updater_version_cmp(BOT_VERSION, ver) == 0 &&
                 (!variant[0] || strcmp(variant, updater_host_variant()) == 0);
    hub_client_send_upgrade_result(state, id, there ? "ok" : "skip",
                                   there ? "" : "no matching UPGRADE_PREPARE");
    return;
  }
  if (strcmp(state->upgrade_target, ver) != 0) {
    hub_client_send_upgrade_result(state, id, "skip",
                                   "commit version differs from prepare");
    return;
  }
  /* Stale: the PREPARE is past its absolute bound, or the link it was heard
   * on is gone and nothing of the run has been heard for the TTL since. */
  time_t now_c = time(NULL);
  if (now_c - state->upgrade_prepared > UPGRADE_PREPARE_MAX ||
      (state->upgrade_link != state->link_ord &&
       now_c - state->upgrade_alive > UPGRADE_PREPARE_TTL)) {
    state->upgrade_id[0] = '\0';
    hub_client_send_upgrade_result(state, id, "skip", "prepare expired");
    return;
  }
  if (variant[0]) usnprintf(state->upgrade_variant, sizeof(state->upgrade_variant), "%s", variant);
  if (state->upgrade_commit_wait[0] && strcmp(state->upgrade_commit_wait, id) == 0)
    return; /* a repeat: the stage is already on it */
  char code[16], note[192];
  if (updater_stage_state(id, ver, code, sizeof(code), note, sizeof(note)) != 1) {
    /* Nothing staged (it expired, failed, or the run never sent STAGE): the
     * stage child gets the build ready, with its beats telling the hub it is
     * alive, and hub_client_stage_tick commits when it is (review UT-4). */
    updater_stage_start(state->executable_path, id, ver, state->upgrade_variant);
    usnprintf(state->upgrade_commit_wait, sizeof(state->upgrade_commit_wait), "%s", id);
    log_message(L_INFO, state, "[UPGRADE] Commit %s: no build staged yet; staging %s first\n", id, ver);
    return;
  }
  hub_client_commit_now(state, id, ver, state->upgrade_variant);
}

/* The staged build for this run goes in.  Returns only when it could not. */
static void hub_client_commit_now(bot_state_t *state, const char *id, const char *ver,
                                  const char *variant) {
  const char *err = NULL;
  if (!updater_hub_commit(state, id, ver, variant, true, &err)) {
    /* Nothing was changed on disk; stay on this build and say why. */
    log_message(L_INFO, state, "[UPGRADE] Commit %s refused: %s\n", id,
                err ? err : "unknown error");
    /* A bad RELEASE (tampered, corrupt, the wrong product) is still "fail"
     * although nothing here changed: every node would hit the same artifact
     * and the run must stop.  Anything else is this bot's own refusal. */
    static const char *const marks[] = {
        UPD_MARK_SHA, UPD_MARK_SIG, UPD_MARK_PRODUCT, UPD_MARK_URL};
    bool integrity = false;
    for (size_t i = 0; err && i < sizeof(marks) / sizeof(marks[0]); i++)
      if (strstr(err, marks[i])) integrity = true;
    hub_client_send_upgrade_result(state, id, integrity ? "fail" : "skip",
                                   err ? err : "failed");
    state->upgrade_id[0] = '\0';
  }
  /* On success updater_hub_commit() does not return: the process is replaced
   * and hub_client_report_upgrade_result() reports in after the restart. */
}

/* id|reason — put the retained build back.  By the time this arrives the new
 * binary is usually already the running process, so undoing it is another
 * exec; a bot that has nothing retained just says so. */
static void hub_client_handle_upgrade_abort(bot_state_t *state,
                                            const char *payload) {
  char id[64] = "", reason[192] = "";
  wire_field(payload, 0, id, sizeof(id));
  wire_tail(payload, 1, reason, sizeof(reason));
  log_message(L_INFO, state, "[UPGRADE] Abort %s: %s\n",
              id[0] ? id : "(no id)", reason[0] ? reason : "no reason given");
  updater_stage_clear();
  state->upgrade_id[0] = '\0';
  state->upgrade_commit_wait[0] = '\0';
  state->upgrade_prepared = 0;
  state->upgrade_alive = 0;
  /* Only the run that installed the build we are running may take it back.
   * A bot that refused the COMMIT (a bad hash, no .ircbot.pass) never moved,
   * and its <exe>.prev is the build from before an earlier, completed run:
   * rolling back to it would walk a healthy node off the version the rest of
   * the mesh is on. */
  if (!id[0] || strcmp(id, state->upgrade_installed_id) != 0) {
    log_message(L_INFO, state,
                "[UPGRADE] Abort %s: this bot is not running that run's build; "
                "nothing to roll back\n", id[0] ? id : "(no id)");
    hub_client_send_upgrade_result(state, id[0] ? id : "-", "aborted",
                                   "not moved by this run");
    return;
  }
  if (!updater_hub_rollback(state, reason[0] ? reason : "hub aborted the upgrade"))
    hub_client_send_upgrade_result(state, id[0] ? id : "-", "aborted",
                                   "nothing retained to roll back to");
  /* A successful rollback execs; the hub sees the old version reappear. */
}

/* Control bytes and DEL in a hub-relayed display field become a space, so a
 * relayed name cannot carry IRC colour/CTCP bytes or a stray CR into an
 * admin's output (review 2026-12-13 HC-7). */
static void tree_field_clean(char *s) {
  for (; *s; s++)
    if ((unsigned char)*s < 0x20 || (unsigned char)*s == 0x7f) *s = ' ';
}

/* Ingest a CMD_BOT_TREE push.  Every field is hub-supplied text that ends up
 * in an admin's IRC client, so each one is length-capped and stripped of
 * control bytes here rather than at render time.  A malformed row is skipped,
 * never partially applied. */
static void hub_client_process_tree(bot_state_t *state, char *payload,
                                    int payload_len) {
  if (!payload || payload_len <= 0) return;
  payload[payload_len] = '\0';

  /* Phase 5: keep the raw bytes before strtok_r mangles them, so a later
   * CMD_BOT_TREE_DELTA edits and re-hashes exactly what the hub hashed.  Too
   * large to hold (-1) means the delta fast-path is off: a delta pulls the
   * whole tree, and the keepalive hash is not checked (it could only pull the
   * same tree again every PING). */
  if (payload_len <= TREE_RAW_MAX) {
    memcpy(state->bot_tree_raw, payload, (size_t)payload_len);
    state->bot_tree_raw_len = payload_len;
  } else {
    state->bot_tree_raw_len = -1;
  }

  int count = 0;
  char *saveptr = NULL;
  for (char *line = strtok_r(payload, "\n", &saveptr);
       line && count < MAX_BOT_TREE_ROWS;
       line = strtok_r(NULL, "\n", &saveptr)) {
    if (line[0] == '\0' || line[1] != '|') continue;

    /* Split on '|' in place: the hub strips '|' from every value it forwards,
     * so a fixed field count is unambiguous. */
    char *f[8] = {0};
    int n = 0;
    char *cur = line + 2;
    while (n < 8) {
      f[n++] = cur;
      char *sep = strchr(cur, '|');
      if (!sep) break;
      *sep = '\0';
      cur = sep + 1;
    }

    bot_tree_row_t row;
    memset(&row, 0, sizeof(row));
    row.kind = (char)tolower((unsigned char)line[0]);

    if (row.kind == 'h' && n >= 5) {
      row.depth = atoi(f[0]);
      usnprintf(row.name, sizeof(row.name), "%s", f[1]);
      usnprintf(row.uuid, sizeof(row.uuid), "%s", f[2]);
      row.online = (atoi(f[3]) != 0);
      row.uptime = (time_t)atoll(f[4]);
      /* Version is the newest field on this row; a hub that does not send it
       * simply leaves the column blank. */
      if (n >= 6 && strcmp(f[5], "-") != 0)
        usnprintf(row.version, sizeof(row.version), "%s", f[5]);
      /* The code base (c / rs) came after it; same rule, blank if absent. */
      if (n >= 7 && strcmp(f[6], "-") != 0)
        usnprintf(row.variant, sizeof(row.variant), "%s", f[6]);
      /* Then the absolute start time, which replaces the uptime field. */
      if (n >= 8) {
        row.started = (time_t)atoll(f[7]);
        row.has_started = true;
      }
    } else if (row.kind == 'b' && n >= 6) {
      row.depth = atoi(f[0]);
      usnprintf(row.name, sizeof(row.name), "%s", f[1]);
      usnprintf(row.uuid, sizeof(row.uuid), "%s", f[2]);
      if (strcmp(f[3], "-") != 0)
        usnprintf(row.version, sizeof(row.version), "%s", f[3]);
      if (strcmp(f[4], "-") != 0)
        usnprintf(row.server, sizeof(row.server), "%s", f[4]);
      row.uptime = (time_t)atoll(f[5]);
      if (n >= 7 && strcmp(f[6], "-") != 0)
        usnprintf(row.variant, sizeof(row.variant), "%s", f[6]);
      if (n >= 8) {
        row.started = (time_t)atoll(f[7]);
        row.has_started = true;
      }
      row.online = true;
    } else if (row.kind == 'd' && n >= 3) {
      usnprintf(row.name, sizeof(row.name), "%s", f[0]);
      usnprintf(row.uuid, sizeof(row.uuid), "%s", f[1]);
      row.uptime = (time_t)atoll(f[2]); /* last seen, not a duration */
      row.online = false;
    } else {
      continue;
    }
    if (strcmp(row.name, "-") == 0) row.name[0] = '\0';
    tree_field_clean(row.name);
    tree_field_clean(row.uuid);
    tree_field_clean(row.version);
    tree_field_clean(row.variant);
    tree_field_clean(row.server);
    if (row.depth < 0) row.depth = 0;
    if (row.depth > MAX_TREE_DEPTH) row.depth = MAX_TREE_DEPTH;
    state->bot_tree[count++] = row;
  }

  state->bot_tree_count = count;
  state->bot_tree_ts = time(NULL);
 /* This logs excessively without much use; commented out for now. log_message(L_DEBUG, state, "[HUB] Bot tree updated (%d rows)\n", count); */
}

/* Phase 5: FNV-1a 64 over the raw tree, matching the hub's tree_fnv64. */
static uint64_t bot_tree_fnv64(const char *s, int n) {
  uint64_t h = 0xcbf29ce484222325ULL; /* FNV-1a 64 offset basis: both hubs and ircbot.rs must match */
  for (int i = 0; i < n; i++) {
    h ^= (unsigned char)s[i];
    h *= 1099511628211ULL;
  }
  return h;
}

/* uuid of a NUL-terminated row line, "" if malformed: field 3 of
 * KIND|depth|name|uuid|..., field 2 of an offline row D|nick|uuid|last_seen.
 * Must match the hubs' tree_row_uuid, which keys the delta ops. */
static void bot_row_uuid(const char *line, char *out, size_t cap) {
  out[0] = '\0';
  int bars = 0;
  int want = line[0] == 'D' ? 2 : 3;
  for (const char *p = line; *p; p++)
    if (*p == '|' && ++bars == want) {
      const char *q = p + 1;
      size_t o = 0;
      while (*q && *q != '|' && o + 1 < cap) out[o++] = *q++;
      out[o] = '\0';
      return;
    }
}

/* A pull should be rare (a delta always hashes right in order); log why at
 * debug so a pull rate in the hub stats can be traced to its cause. */
static void hub_client_request_tree_pull(bot_state_t *state, const char *why) {
  log_message(L_DEBUG, state, "[HUB] Tree delta not applied (%s); pulling the whole tree\n", why);
  hub_seal_frame(state, CMD_BOT_TREE_PULL, "", 0);
}

/* A hub keepalive's "t|<fnv64hex>": our tree hashing to it is a refresh (the
 * stale clock restarts, nothing is sent); anything else pulls the whole tree.
 * A payload without t| (the hub has a tree frame for us still queued, or no
 * tree yet) is ignored. */
static void hub_client_check_tree_hash(bot_state_t *state, const char *p) {
  if (strncmp(p, "t|", 2) != 0) return;
  char *end = NULL;
  errno = 0;
  unsigned long long want = strtoull(p + 2, &end, 16);
  if (errno || !end || end == p + 2 || *end) return;
  int clen = state->bot_tree_raw_len;
  if (clen < 0) return; /* too large to hold: nothing to compare */
  if (clen == 0 || clen > TREE_RAW_MAX) {
    hub_client_request_tree_pull(state, "keepalive: no tree yet");
    return;
  }
  if (bot_tree_fnv64(state->bot_tree_raw, clen) != (uint64_t)want) {
    hub_client_request_tree_pull(state, "keepalive hash mismatch");
    return;
  }
  state->bot_tree_ts = time(NULL);
}

/* ---- Config deltas (CMD_CONFIG_DELTA 0x91, 2.5.4) --------------------------
 * cfg_text is the exact text the hub's last full config (or the last delta we
 * rebuilt) left us holding.  Plan: irchub/docs/plans/2026-11-20_config_delta_plan.md
 * §4.3a — a delta is applied only when our text hashes to its base and the
 * rebuilt one to its result, all in scratch, then through the unchanged
 * full-config apply; anything else is one CMD_CONFIG_PULL. */
static void cfg_text_wipe(bot_state_t *state) {
  if (state->cfg_text) {
    secure_wipe(state->cfg_text, state->cfg_text_len);
    free(state->cfg_text);
  }
  state->cfg_text = NULL;
  state->cfg_text_len = 0;
}

/* Take `t` (malloc'd, `n` bytes) as the text we hold. */
static void cfg_text_take(bot_state_t *state, char *t, size_t n) {
  cfg_text_wipe(state);
  state->cfg_text = t;
  state->cfg_text_len = n;
}

static bool cfg_sha_hex(const char *t, size_t n, char out[CFGD_HASH_HEX + 1]) {
  static const char hx[] = "0123456789abcdef";
  unsigned char h[32];
  unsigned int hl = 0;
  if (EVP_Digest(t, n, h, &hl, EVP_sha256(), NULL) != 1 || hl != 32) return false;
  for (int i = 0; i < 32; i++) {
    out[2 * i] = hx[h[i] >> 4];
    out[2 * i + 1] = hx[h[i] & 15];
  }
  out[CFGD_HASH_HEX] = '\0';
  return true;
}

/* One pull per CFG_PULL_MIN_GAP: a burst of bad frames is one full push. */
static void hub_client_request_config_pull(bot_state_t *state, const char *why) {
  time_t now = time(NULL);
  if (state->cfg_pull_at && now - state->cfg_pull_at < CFG_PULL_MIN_GAP) return;
  state->cfg_pull_at = now;
  log_message(L_DEBUG, state, "[HUB] Config delta not applied (%s); pulling the whole config\n",
              why);
  hub_seal_frame(state, CMD_CONFIG_PULL, "", 0);
}

/* A keepalive's "c|<sha256hex>": the text we should hold.  Ours hashing to
 * anything else (or holding none) pulls a full config. */
static void hub_client_check_config_hash(bot_state_t *state, const char *hex) {
  if (strlen(hex) != CFGD_HASH_HEX) return;
  char mine[CFGD_HASH_HEX + 1];
  if (!state->cfg_text) {
    hub_client_request_config_pull(state, "keepalive: no config yet");
    return;
  }
  if (!cfg_sha_hex(state->cfg_text, state->cfg_text_len, mine)) return;
  if (memcmp(mine, hex, CFGD_HASH_HEX) != 0)
    hub_client_request_config_pull(state, "keepalive hash mismatch");
}

static void hub_client_process_config_data(bot_state_t *state, const char *payload);

bool hub_client_send_irc_link(bot_state_t *state, const char *payload) {
  if (!state->hub_authenticated || !state->pool_hub_seen) return false;
  return hub_send_frame(state, CMD_BOT_IRC_LINK, payload, (int)strlen(payload));
}

bool hub_client_send_chan_state(bot_state_t *state, const char *payload) {
  if (!state->hub_authenticated || !state->pool_hub_seen) return false;
  return hub_send_frame(state, CMD_BOT_CHAN_STATE, payload, (int)strlen(payload));
}

bool hub_client_send_server_report(bot_state_t *state, const char *payload) {
  if (!state->hub_authenticated || !state->pool_hub_seen) return false;
  return hub_send_frame(state, CMD_SERVER_REPORT, payload, (int)strlen(payload));
}

/* Ingest a CMD_CONFIG_DELTA: rebuild the full text, check it, apply it. */
static void hub_client_process_config_delta(bot_state_t *state, const char *payload, int plen) {
  char base_hex[CFGD_HASH_HEX], new_hex[CFGD_HASH_HEX], mine[CFGD_HASH_HEX + 1];
  if (plen <= 0 || cfgd_header(payload, (size_t)plen, base_hex, new_hex) != 0) {
    hub_client_request_config_pull(state, "bad header");
    return;
  }
  if (!state->cfg_text) {
    hub_client_request_config_pull(state, "no base config");
    return;
  }
  if (!cfg_sha_hex(state->cfg_text, state->cfg_text_len, mine) ||
      memcmp(mine, base_hex, CFGD_HASH_HEX) != 0) {
    hub_client_request_config_pull(state, "base mismatch");
    return;
  }
  /* +1: the apply takes a NUL-terminated string. */
  char *scratch = malloc((size_t)MAX_CONFIG_PAYLOAD + 1);
  if (!scratch) {
    hub_client_request_config_pull(state, "out of memory");
    return;
  }
  const char *why = NULL;
  long n = cfgd_patch(state->cfg_text, state->cfg_text_len, payload, (size_t)plen, scratch,
                      (size_t)MAX_CONFIG_PAYLOAD, &why);
  if (n < 0 || !cfg_sha_hex(scratch, (size_t)n, mine) ||
      memcmp(mine, new_hex, CFGD_HASH_HEX) != 0) {
    secure_wipe(scratch, (size_t)MAX_CONFIG_PAYLOAD + 1);
    free(scratch);
    hub_client_request_config_pull(state, n < 0 ? why : "result mismatch");
    return;
  }
  scratch[n] = '\0';
  log_message(L_INFO, state, "[HUB] Received config delta from hub (%d bytes -> %ld)\n", plen, n);
  /* Hold an exact-size copy; the apply gets the scratch buffer itself. */
  char *held = malloc((size_t)n + 1);
  if (!held) {
    secure_wipe(scratch, (size_t)MAX_CONFIG_PAYLOAD + 1);
    free(scratch);
    hub_client_request_config_pull(state, "out of memory");
    return;
  }
  memcpy(held, scratch, (size_t)n + 1);
  cfg_text_take(state, held, (size_t)n);
  hub_client_process_config_data(state, scratch);
  secure_wipe(scratch, (size_t)n + 1);
  free(scratch);
}

/* Ingest a CMD_BOT_TREE_DELTA: `<fnvhex>\n` then `-|uuid` / `+|anchor|row` ops.
 * Apply them to our raw tree, and accept only if the result hashes to <fnvhex>;
 * any divergence (a missed or mis-ordered row, no base tree yet, overflow)
 * pulls the whole tree instead.  Correctness never depends on the delta: the
 * hash is the gate, the pull the fallback. */
static void hub_client_process_tree_delta(bot_state_t *state, char *payload, int payload_len) {
  if (!payload || payload_len <= 0) return;
  payload[payload_len] = '\0';
  int clen = state->bot_tree_raw_len;
  if (clen <= 0 || clen > TREE_RAW_MAX) {
    hub_client_request_tree_pull(state, clen < 0 ? "tree too large to hold" : "no base tree");
    return;
  }
  char *saveptr = NULL;
  char *first = strtok_r(payload, "\n", &saveptr);
  char *end = NULL;
  errno = 0;
  unsigned long long want = first ? strtoull(first, &end, 16) : 0;
  if (!first || errno || !end || *end) {
    hub_client_request_tree_pull(state, "bad header");
    return;
  }

  static char cur[TREE_RAW_MAX + 1];
  memcpy(cur, state->bot_tree_raw, (size_t)clen);
  cur[clen] = '\0';
  /* The rows as the hub keys them (bot_row_uuid); every key is unique and
   * non-empty, or the hub sends the whole tree instead of a delta. */
  typedef struct {
    char *line;
    char  uuid[64];
  } drow_t;
  enum { DROWS_MAX = MAX_BOT_TREE_ROWS + 8 };
  static drow_t rows[DROWS_MAX];
  int nl = 0;
  bool overflow = false;
  char *sp = NULL;
  for (char *ln = strtok_r(cur, "\n", &sp); ln; ln = strtok_r(NULL, "\n", &sp)) {
    if (nl >= DROWS_MAX) {
      overflow = true; /* more rows than we track: pull rather than drop some */
      break;
    }
    rows[nl].line = ln;
    bot_row_uuid(ln, rows[nl].uuid, sizeof(rows[nl].uuid));
    nl++;
  }

  /* An applicable delta deletes at most every old row and adds at most every
   * new one, so more ops than twice the rows we track cannot be one: refuse a
   * huge frame before it costs a rescan per op. */
  int nops = 0;
  for (char *op = strtok_r(NULL, "\n", &saveptr); op && !overflow;
       op = strtok_r(NULL, "\n", &saveptr)) {
    if (++nops > 2 * DROWS_MAX) {
      overflow = true;
      break;
    }
    char *u = NULL, *row = NULL, ru[64] = "";
    if (op[0] == '-' && op[1] == '|') {
      u = op + 2;
    } else if (op[0] == '+' && op[1] == '|') {
      char *bar = strchr(op + 2, '|');
      if (!bar) continue;
      *bar = '\0';
      row = bar + 1;
      bot_row_uuid(row, ru, sizeof(ru));
      if (!ru[0]) {
        overflow = true; /* a row with no key cannot be one the hub sent */
        break;
      }
      u = ru;
    } else {
      continue;
    }
    /* `-` removes the row; `+` replaces it, after its anchor (`^` = head). */
    for (int i = 0; i < nl; i++)
      if (strcmp(rows[i].uuid, u) == 0) {
        memmove(&rows[i], &rows[i + 1], (size_t)(nl - i - 1) * sizeof(rows[0]));
        nl--;
        break;
      }
    if (!row) continue;
    const char *anchor = op + 2;
    int pos = nl;
    if (strcmp(anchor, "^") == 0)
      pos = 0;
    else
      for (int i = 0; i < nl; i++)
        if (strcmp(rows[i].uuid, anchor) == 0) {
          pos = i + 1;
          break;
        }
    if (nl >= DROWS_MAX) {
      overflow = true;
      break;
    }
    memmove(&rows[pos + 1], &rows[pos], (size_t)(nl - pos) * sizeof(rows[0]));
    rows[pos].line = row;
    memcpy(rows[pos].uuid, ru, sizeof(ru));
    nl++;
  }

  static char nraw[TREE_RAW_MAX + 1];
  int o = 0;
  for (int i = 0; i < nl && !overflow; i++) {
    int w = usnprintf(nraw + o, sizeof(nraw) - (size_t)o, "%s\n", rows[i].line);
    if (w < 0 || w >= (int)sizeof(nraw) - o)
      overflow = true;
    else
      o += w;
  }
  if (overflow || bot_tree_fnv64(nraw, o) != (uint64_t)want) {
    hub_client_request_tree_pull(state, "hash mismatch");
    return;
  }

  /* Accept: the applied tree matches the hub's.  Re-parse it for the renderer
   * (a separate copy; process_tree mangles what it parses). */
  if (o <= 0) {
    /* The delta emptied the tree: process_tree ignores an empty payload, so
     * clear it here or the stale rows stay (review 2026-12-13 HC-15). */
    state->bot_tree_raw_len = 0;
    state->bot_tree_count = 0;
    state->bot_tree_ts = time(NULL);
    return;
  }
  static char parsebuf[TREE_RAW_MAX + 1];
  memcpy(parsebuf, nraw, (size_t)o);
  hub_client_process_tree(state, parsebuf, o);
}

/* Push a single key=value change to the hub via CMD_BOT_DELTA.
 * This is a targeted update that the hub fans out as one DELTA per peer,
 * instead of the full config push which fans out ~50 lines.  Falls back to
 * hub_client_push_config if ts == 0 or key is empty. */
bool hub_client_push_delta(bot_state_t *state, const char *key,
                           const char *value, time_t ts) {
  if (!key || key[0] == '\0') return false;
  if (state->hub_count == 0 || state->hub_fd == -1 ||
      !state->hub_authenticated) return false;

  char payload[MAX_BUFFER];
  /* h/n carry a name the full push escapes ('|' -> %7C); the hub stores the
   * value as sent and splits the delta on '|'. */
  const char *wire = value ? value : "";
  if (value && (key[0] == 'h' || key[0] == 'n') && key[1] == '\0')
    wire = field_esc_tmp(value);
  int pay_len = usnprintf(payload, sizeof(payload), "%s|%s|%ld",
                         key, wire, (long)(ts ? ts : time(NULL)));
  /* The whole frame -- length, IV, [cmd][len:4], payload, tag -- must fit
   * plain[] / cipher[] and the hub's MAX_BUFFER receive cap; a payload just
   * under sizeof(payload) ran both buffers past their end. */
  if (pay_len <= 0 ||
      pay_len > MAX_BUFFER - (4 + GCM_IV_LEN + 5 + GCM_TAG_LEN)) return false;

  if (!hub_seal_frame(state, CMD_BOT_DELTA, payload, pay_len)) {
    log_message(L_INFO, state, "[HUB] Delta push failed, falling back\n");
    return false;
  }
  log_message(L_DEBUG, state, "[HUB] Delta pushed: %s=%s ts=%ld\n",
              key, value ? value : "", (long)ts);
  return true;
}

/* hl|<addr>/<fp>,...: the hubs this bot dials, so the hub console's hub del
 * can say which bots still list a hub.  <fp> is the first 8 bytes of SHA-256
 * over the hub's pinned Ed25519 key, in hex: never the key.  An address the
 * hub would refuse (over HL_ADDR_MAX, or a byte outside a host:port) goes out
 * empty.  The hub stamps the record itself.  0 when it does not fit. */
static int hub_client_hublist_line(const bot_state_t *state, char *out, size_t cap) {
  int w = usnprintf(out, cap, "hl|");
  if (w < 0 || (size_t)w >= cap) return 0;
  size_t o = (size_t)w;
  int n = 0;
  for (int i = 0; i < state->hub_count && i < MAX_HUBS; i++) {
    const hub_entry_t *he = &state->hubs[i];
    if (!he->ed_pub_set) continue;
    unsigned char md[EVP_MAX_MD_SIZE];
    unsigned int mdl = 0;
    if (EVP_Digest(he->ed_pub, sizeof(he->ed_pub), md, &mdl, EVP_sha256(), NULL) != 1 ||
        mdl < 8)
      continue;
    bool addr_ok = he->addr[0] && strlen(he->addr) <= HL_ADDR_MAX;
    for (const char *p = he->addr; addr_ok && *p; p++)
      addr_ok = isalnum((unsigned char)*p) || strchr(".:-_[]", *p);
    w = usnprintf(out + o, cap - o, "%s%s/%02x%02x%02x%02x%02x%02x%02x%02x", n ? "," : "",
                 addr_ok ? he->addr : "", md[0], md[1], md[2], md[3], md[4], md[5], md[6],
                 md[7]);
    if (w < 0 || (size_t)w >= cap - o) return 0;
    o += (size_t)w;
    n++;
  }
  w = usnprintf(out + o, cap - o, "\n");
  if (w < 0 || (size_t)w >= cap - o) return 0;
  return (int)(o + (size_t)w);
}

/**
 * Generate config payload for hub sync
 * Includes: c| (channels), h| (hostmask), n| (nick), v| (protocol version),
 * hl| (the hubs this bot dials)
 * Excludes: a|, o|, m| (hub-authoritative; pushed separately by
 * hub_client_push_admin_delta) and the local-only s|, u|, g|, l|, i|, k|
 * K| (what this bot saw on IRC) goes out for every managed channel, under
 * every opt (enforcement is never gated, D43).
 * Under opt 'h' (OPT_HUB_ONLY_MUTATIONS) c| is omitted, as are all but the
 * pending bot-written B| lines: the bot refuses join/part locally, so its
 * c| records can only be the hub's own copy,
 * and irchub's process_bot_config_push rejects them by type before any
 * timestamp compare — pushing them would just log one REJECTED line per
 * record on every connect.  (The retired bot password p| is never sent.)
 */
static void hub_client_generate_config_payload(bot_state_t *state, char *buffer,
                                               int max_len, int *ban_end) {
  int offset = 0;
  int written;
  const bool hub_only = is_opt_set(state, OPT_HUB_ONLY_MUTATIONS);

  /* 2.5.5: the network id this bot holds and the hubs it dials lead the
   * push, so a push the hub splits carries them in its first frame (the hub
   * checks both before it takes anything in). */
  if (state->net_id[0]) {
    written = usnprintf(buffer + offset, (size_t)(max_len - offset), "ni|%s|%c\n",
                       state->net_id, state->net_sealed ? 'S' : 'P');
    if (written > 0 && written < max_len - offset) offset += written;
  }
  {
    char hl[HL_VALUE_MAX + 8];
    written = hub_client_hublist_line(state, hl, sizeof(hl));
    if (written > 0 && written < max_len - offset) {
      memcpy(buffer + offset, hl, (size_t)written);
      offset += written;
    }
  }

  // Channels (c|: existence and the admin's key; none under opt 'h'), then
  // what this bot saw on IRC (K|, every opt: enforcement, D43).
  for (chan_t *c = state->chanlist; c != NULL && !hub_only; c = c->next) {
    if (c->timestamp == 0 && !c->is_managed)
      continue; /* known only from its C| line: no c| of its own yet */
    const char *op = c->is_managed ? "add" : "del";
    log_message(L_DEBUG, state, "[HUB-PUSH] Channel %s: is_managed=%d op=%s ts=%ld\n",
                c->name, c->is_managed, op, (long)c->timestamp);
    written = usnprintf(buffer + offset, (size_t)(max_len - offset),
                       "c|%s|%s|%d|%s|%ld\n", field_esc_tmp(c->name), c->ckey,
                       (int)c->modes, op,
                       (long)c->timestamp);
    if (written < 0 || written >= max_len - offset)
      break;
    offset += written;
  }
  for (chan_t *c = state->chanlist; c != NULL; c = c->next) {
    if (!c->is_managed || c->l_ts == 0)
      continue;
    written = chan_format_l(c, buffer + offset, (size_t)(max_len - offset));
    if (written < 0)
      break;
    offset += written;
  }

  /* Bot-written bans (automatic bans) the hub has not got yet -- written
   * while the link was down.  Always pushed, whatever opt 'h' says (D43). */
  for (int i = 0; i < state->cfg_ban_count; i++) {
    const cfg_ban_t *b = &state->cfg_bans[i];
    if (!b->push_pending || !state->bot_uuid[0] ||
        strcmp(b->setter, state->bot_uuid) != 0)
      continue;
    char bl[B_LINE_MAX + 2];
    int n = chancfg_format_b_line(b, bl, sizeof(bl));
    if (n <= 0 || n >= max_len - offset)
      break;
    memcpy(buffer + offset, bl, (size_t)n);
    offset += n;
    buffer[offset] = '\0';
    if (ban_end) ban_end[i] = offset; /* HC-2: written, ends here */
  }

  /* Admin/oper/mask records are hub-authoritative — bots receive them from hub,
   * they do NOT push them back. IRC admin commands (+admin, +usermask, etc.)
   * update local state and call hub_client_push_config, but only the bot-local
   * fields (channels, nick, hostmask) are included in the push payload.
   * The hub manages a|/o|/m| records via CMD_ADMIN_* commands only. */

  /* Protocol capability (passwordless.md §3.4), sent on every push and under
   * every opt.  The hub records it on this connection only and refuses a bot
   * below BOT_PROTO_USER_FLAGS.  (Bot->hub push namespace — unrelated to the
   * v| vhost line in the local config file.)  The timestamp field is unused. */
  written = usnprintf(buffer + offset, (size_t)(max_len - offset), "v|%d|%d\n",
                     BOT_PROTO_VERSION, 1);
  if (written > 0 && written < max_len - offset) {
    offset += written;
  }

  // Hostmask — use the timestamp captured when actual_hostname last changed;
  // never use time(NULL) here or every push looks like new data to the hub.
  /* 2.5.5 F1: never before the NETWORK= check; a mask left out is held, so
   * it goes out as a delta once the check passes (review I2). */
  if (state->actual_hostname[0] != '\0' && state->actual_hostname_ts > 0 &&
      !netcheck_passed(state))
    state->own_mask_held = true;
  if (state->actual_hostname[0] != '\0' && state->actual_hostname_ts > 0 &&
      netcheck_passed(state)) {
    written = usnprintf(buffer + offset, (size_t)(max_len - offset), "h|%s|%ld\n",
                       field_esc_tmp(state->actual_hostname), (long)state->actual_hostname_ts);
    if (written > 0 && written < max_len - offset) {
      offset += written;
    }
  }

  // Nick — same stable-timestamp rule.
  if (state->current_nick[0] != '\0' && state->current_nick_ts > 0) {
    written = usnprintf(buffer + offset, (size_t)(max_len - offset), "n|%s|%ld\n",
                       field_esc_tmp(state->current_nick), (long)state->current_nick_ts);
    if (written > 0 && written < max_len - offset) {
      offset += written;
    }
  }

  buffer[offset] = '\0';
}

/* Whether a frame for bot `uuid` can travel through the hub mesh: the bot
 * tree the hubs sent us shows that bot linked under a hub.  A bot shown
 * disconnected, or missing, cannot be reached that way (every hub drops a
 * relayed ~B2 for it as "not found locally"), so the caller goes over IRC
 * instead.  No tree yet: assume the hub can. */
bool hub_client_bot_on_hub(const bot_state_t *state, const char *uuid) {
  if (!uuid || !uuid[0]) return false;
  if (state->bot_tree_count == 0) return true;
  for (int i = 0; i < state->bot_tree_count; i++) {
    const bot_tree_row_t *r = &state->bot_tree[i];
    if (strcmp(r->uuid, uuid) == 0) return r->kind == 'b';
  }
  return false;
}

/* Route a sealed bot command ("~B2 <b64>") to a specific bot by UUID via hub
 * relay.  The hub forwards it opaquely as "<sender_uuid>|~B2 <b64>".
 * Returns true if the frame was sent to the hub; false to fall back to PRIVMSG. */
bool hub_client_relay_bot_command(bot_state_t *state, const char *target_uuid,
                                  const char *frame_line) {
  if (!state->hub_connected || !state->hub_authenticated ||
      state->hub_fd == -1)
    return false;

  char payload[MAX_BUFFER];
  int pay_len = usnprintf(payload, sizeof(payload), "%s|%s",
                         target_uuid, frame_line);
  if (pay_len <= 0 || pay_len >= (int)sizeof(payload)) return false;
  if (!hub_send_frame(state, CMD_BOT_RELAY, payload, pay_len)) return false;
  log_message(L_DEBUG, state,
              "[BOT-COMM] CMD_BOT_RELAY sent to hub for %s\n",
              bot_who(state, 'b', target_uuid));
  return true;
}

/* Ask the mesh to let us into a channel.  Only `kind|channel` goes on the
 * wire: the hub resolves our nick and hostmask from its own records, so this
 * frame cannot be used to ask for someone else's mask to be unbanned. */
/* A request id the hub hands back in CMD_USER_CHAN_RESULT: 8 random bytes as
 * 16 hex ([A-Za-z0-9-], USER_CHAN_RID_MAX).  Not a secret: the hub answers
 * only on the link the request came in on. */
bool hub_client_new_rid(char *out, size_t cap) {
  unsigned char rnd[8];
  if (cap < 2 * sizeof(rnd) + 1 || RAND_bytes(rnd, sizeof(rnd)) != 1) return false;
  for (size_t i = 0; i < sizeof(rnd); i++) usnprintf(out + 2 * i, 3, "%02x", rnd[i]);
  return true;
}

/* `kind|channel|rid`: every hub the mesh admits answers the rid (2.5.5: the
 * 2-field form is gone).  No rid: nothing is sent. */
bool hub_client_send_chan_request(bot_state_t *state, const char *kind,
                                  const char *channel, const char *rid) {
  if (!state->hub_connected || !state->hub_authenticated ||
      state->hub_fd == -1 || !rid || !rid[0])
    return false;

  char payload[MAX_CHAN + 16 + USER_CHAN_RID_MAX + 2];
  int pay_len = usnprintf(payload, sizeof(payload), "%s|%s|%s", kind, field_esc_tmp(channel), rid);
  if (pay_len <= 0 || pay_len >= (int)sizeof(payload))
    return false;
  if (!hub_send_frame(state, CMD_CHAN_REQUEST, payload, pay_len))
    return false;

  log_message(L_INFO, state, "[CHANREQ] Sent %s request for %s to hub\n", kind,
              channel);
  return true;
}

/* Answer one -- today only a `key`.  `data` carries the key, so the buffer is
 * wiped before returning rather than being left on the stack. */
bool hub_client_send_chan_reply(bot_state_t *state, const char *request_id,
                                const char *kind, const char *channel,
                                const char *status, const char *data) {
  if (!state->hub_connected || !state->hub_authenticated ||
      state->hub_fd == -1)
    return false;

  char payload[MAX_CHAN + MAX_KEY + 96];
  int pay_len = usnprintf(payload, sizeof(payload), "%s|%s|%s|%s|%s", request_id,
                         kind, field_esc_tmp(channel), status, data ? data : "");
  bool ok = false;
  if (pay_len > 0 && pay_len < (int)sizeof(payload))
    ok = hub_send_frame(state, CMD_CHAN_REPLY, payload, pay_len);
  secure_wipe(payload, sizeof(payload));
  return ok;
}

/* Push all user/mask records to hub via CMD_CONFIG_PUSH so the hub can store
 * and broadcast newly created or modified admin/oper/mask records.  The hub's
 * process_bot_config_push uses strict ts > stored_ts, so unchanged records
 * (same timestamp) are silently rejected — only new or modified ones land. */
void hub_client_push_admin_delta(bot_state_t *state) {
  if (!state->hub_authenticated || state->hub_fd == -1) {
    /* No hub link: send it after the next authentication (see
     * admin_delta_pending).  The flag is saved at once, so a restart before
     * then still pushes: the records carry their newer timestamps, and the
     * hub's LWW keeps whichever side changed last. */
    if (state->hub_count > 0 && !state->admin_delta_pending) {
      state->admin_delta_pending = true;
      config_write_local_with_state_pass(state);
    }
    return;
  }
  /* Cleared once every frame went out; either way the debounced flush saves
   * the flag's new value. */
  state->admin_delta_pending = true;
  state->config_dirty = true;

  /* Every record goes out: when the lines exceed one frame they are split
   * across several CMD_CONFIG_PUSH frames at line boundaries (the hub applies
   * each line independently, LWW by timestamp).  Users precede masks so a new
   * user always lands before its first mask. */
  const int chunk_cap = MAX_BUFFER - 64;
  char payload[MAX_BUFFER];
  int offset = 0, frames = 0;
  /* then the admin flags and oper channel bindings (uf| / uc|), after the
   * users they name */
  int nu = state->user_record_count, nm = state->mask_record_count;
  int nf = state->uflag_record_count;
  int total_lines = nu + nm + nf + state->uchan_record_count;

  for (int i = 0; i < total_lines; i++) {
    char line[CFG_MASK_LINE_MAX > CFG_USER_LINE_MAX ? CFG_MASK_LINE_MAX
                                                    : CFG_USER_LINE_MAX];
    int w;
    if (i < nu) {
      w = config_format_user_line(&state->user_records[i], line, sizeof(line));
    } else if (i < nu + nm) {
      const mask_record_t *m = &state->mask_records[i - nu];
      w = usnprintf(line, sizeof(line), "m|%s|%s|%s|%ld|%ld\n", m->uuid,
                   field_esc_tmp(m->mask), m->is_active ? "add" : "del", (long)m->last_used,
                   (long)m->timestamp);
    } else if (i < nu + nm + nf) {
      w = access_format_uflag(&state->uflag_records[i - nu - nm], line, sizeof(line));
    } else {
      w = access_format_uchan(&state->uchan_records[i - nu - nm - nf], line, sizeof(line));
    }
    if (w <= 0 || w >= (int)sizeof(line)) {
      log_message(L_INFO, state, "[HUB] Admin delta: record %d too long; "
                                 "skipped\n", i);
      continue;
    }
    if (offset + w > chunk_cap) {
      if (!hub_send_frame(state, CMD_CONFIG_PUSH, payload, offset)) return;
      frames++;
      offset = 0;
    }
    memcpy(payload + offset, line, (size_t)w);
    offset += w;
  }
  if (offset > 0) {
    if (!hub_send_frame(state, CMD_CONFIG_PUSH, payload, offset)) return;
    frames++;
  }
  state->admin_delta_pending = false;
  if (frames > 0)
    log_message(L_INFO, state,
                "[HUB] Admin delta pushed (%d user, %d mask records, %d "
                "frame%s)\n", state->user_record_count,
                state->mask_record_count, frames, frames == 1 ? "" : "s");
}

#define CFG_PUSH_BUF (8 * MAX_BUFFER) /* the full push, before it is split */
/**
 * Push full config to hub
 * Called: After authentication, after config changes
 */
void hub_client_push_config(bot_state_t *state) {
  if (state->hub_count == 0 || state->hub_fd == -1 ||
      !state->hub_authenticated) {
    log_message(L_DEBUG, state, "[HUB-PUSH] Skipped push: hub_count=%d hub_fd=%d auth=%d\n",
                state->hub_count, state->hub_fd, state->hub_authenticated);
    return; // Not hub-managed or not connected
  }

  /* HC-2: the full push can exceed one frame (many pending bans, long
   * reasons), so it is built in a heap buffer and sent as several
   * CMD_CONFIG_PUSH frames cut at line boundaries (the hub applies each line
   * on its own, LWW by stamp; ni|/hl| lead, so they ride the first frame).
   * push_pending is cleared only for B| lines of a frame that went out. */
  const int chunk_cap = MAX_BUFFER - 64; /* what hub_seal_frame accepts */
  char *payload = malloc(CFG_PUSH_BUF);
  int *ban_end = calloc((size_t)(state->cfg_ban_count > 0 ? state->cfg_ban_count : 1),
                        sizeof(int));
  if (!payload || !ban_end) {
    free(payload);
    free(ban_end);
    log_message(L_INFO, state, "[HUB] Failed to push config (out of memory)\n");
    return;
  }
  hub_client_generate_config_payload(state, payload, CFG_PUSH_BUF, ban_end);
  int total = (int)strlen(payload);

  if (total == 0) {
    log_message(L_DEBUG, state, "[HUB] No config to push\n");
  } else {
    log_message(L_DEBUG, state, "[HUB-SYNC] Pushing config to hub (%d bytes)\n", total);
    int start = 0, frames = 0;
    bool ok = true;
    while (start < total) {
      int end = total;
      if (total - start > chunk_cap) {
        end = start + chunk_cap;
        while (end > start && payload[end - 1] != '\n') end--;
        if (end == start) { ok = false; break; } /* one line over a frame */
      }
      if (!hub_send_frame(state, CMD_CONFIG_PUSH, payload + start, end - start)) {
        ok = false;
        break;
      }
      frames++;
      for (int i = 0; i < state->cfg_ban_count; i++)
        if (ban_end[i] > start && ban_end[i] <= end)
          state->cfg_bans[i].push_pending = false;
      start = end;
    }
    if (ok)
      log_message(L_INFO, state, "[HUB] Config pushed to hub (%d frame%s)\n", frames,
                  frames == 1 ? "" : "s");
    else
      log_message(L_INFO, state, "[HUB] Failed to push config (%d of %d bytes sent)\n",
                  start, total);
  }
  secure_wipe(payload, CFG_PUSH_BUF);
  free(payload);
  free(ban_end);
}

/* Push what this bot saw on a channel (K|) after a live MODE change or a
 * key another bot handed over.  Never c|: that would move the channel's
 * existence stamp, and a delete it races would be undone. */
void hub_client_push_channel(bot_state_t *state, chan_t *chan) {
  if (state->hub_count == 0 || state->hub_fd == -1 ||
      !state->hub_authenticated || !chan->is_managed || chan->l_ts == 0)
    return;
  char payload[CHAN_K_LINE_MAX];
  int pay_len = chan_format_l(chan, payload, sizeof(payload));
  if (pay_len > 0 && hub_send_frame(state, CMD_CONFIG_PUSH, payload, pay_len)) {
    chan->enf_pending = false;
    log_message(L_INFO, state, "[HUB] Pushed channel %s modes=%d to hub\n",
                chan->name, (int)chan->modes);
  }
  secure_wipe(payload, sizeof(payload));
}

/* Complete record lines ("B|...\n") to the hub as one CMD_CONFIG_PUSH.  The
 * path a bot's own enforcement writes take: never gated by opt 'h' (D43). */
bool hub_client_push_lines(bot_state_t *state, const char *lines, size_t len) {
  if (state->hub_count == 0 || state->hub_fd == -1 ||
      !state->hub_authenticated || !lines || len == 0)
    return false;
  return hub_send_frame(state, CMD_CONFIG_PUSH, lines, (int)len);
}

/* ---- CMD_CHAN_EVENT emitter (D42) ---------------------------------------
 * One frame per enforcement action: "#chan|action|target|detail".  Limits,
 * all bot-side so a flood of events cannot become a flood to the hub:
 *   - the same (chan, action, target) at most once per CHAN_EVENT_DEDUPE_SECS;
 *   - at most CHAN_EVENT_WINDOW_MAX events per CHAN_EVENT_WINDOW_SECS;
 * excess is counted, and the count goes out once as "N events suppressed"
 * (target "*") as soon as the window has room again: after the next sent
 * event, or on the heartbeat tick (chan_event_flush_summary). */
static const char *const CHAN_EVENT_ACTIONS[] = {
  "deop", "reop", "kick", "ban", "unban", "moderevert", "limit", "floodtrip",
  "ignore", NULL
};

/* Copy src into dst (cap bytes incl. NUL) with control bytes and the record
 * delimiter flattened to spaces. */
static void event_clean(char *dst, size_t cap, const char *src) {
  size_t k = 0;
  for (; src && *src && k + 1 < cap; src++)
    dst[k++] = ((unsigned char)*src < 0x20 || *src == 0x7f || *src == '|')
                   ? ' ' : *src;
  dst[k] = '\0';
}

/* The summary of what the limiter held back, once, in its own slot of the
 * window (so a summary can never itself start a flood).  Tried after every
 * sent event and on the heartbeat tick: a bot that goes quiet still reports
 * what it held back once the window frees (hardening O1, 2.5.6; it used to
 * wait for the next allowed event, minutes late or never). */
static void chan_event_flush_summary(bot_state_t *state, time_t now) {
  chan_event_lim_t *lim = &state->chan_event;
  if (lim->suppressed == 0) return;
  time_t first = lim->window[lim->widx];
  if (first != 0 && now - first < CHAN_EVENT_WINDOW_SECS) return;
  char sd[48];
  char out[MAX_CHAN + 16 + CHAN_EVENT_TARGET_MAX + CHAN_EVENT_DETAIL_MAX + 8];
  usnprintf(sd, sizeof(sd), "%u events suppressed", lim->suppressed);
  int n = usnprintf(out, sizeof(out), "%s|%s|*|%s", field_esc_tmp(lim->sup_chan),
                    lim->sup_action, sd);
  if (n <= 0 || n >= (int)sizeof(out)) return;
  lim->window[lim->widx] = now;
  lim->widx = (lim->widx + 1) % CHAN_EVENT_WINDOW_MAX;
  if (hub_send_frame(state, CMD_CHAN_EVENT, out, n))
    lim->suppressed = 0;
}

/* A CMD_BOT_FLOOD source: printable, no '|', no space, 1..FLOOD_SRC_MAX. */
static bool flood_src_ok(const char *s) {
  size_t n = s ? strlen(s) : 0;
  if (n == 0 || n > FLOOD_SRC_MAX) return false;
  for (; *s; s++)
    if ((unsigned char)*s <= 0x20 || (unsigned char)*s >= 0x7f || *s == '|') return false;
  return true;
}

bool hub_client_flood_report(bot_state_t *state, const char *kind, const char *source,
                             int n, int s, long long since_ms, long long until_ms) {
  if (!kind || !flood_src_ok(source) || !state->hub_link_v2 || state->hub_fd == -1 ||
      !state->hub_authenticated)
    return false;
  time_t now = time(NULL);
  if (now - state->flood_rep_window >= FLOOD_REPORT_WINDOW_SECS) {
    state->flood_rep_window = now;
    state->flood_rep_count = 0;
  }
  if (state->flood_rep_count >= FLOOD_REPORT_MAX) return false; /* the next link-up replays */
  /* monotonic ms -> unix seconds */
  long long mono = flood_now_ms();
  long long since = since_ms > 0 ? (long long)now - (mono - since_ms) / 1000 : 0;
  long long until = until_ms > 0 ? (long long)now + (until_ms - mono + 999) / 1000 : 0;
  if (since < 0) since = 0;
  char out[32 + FLOOD_SRC_MAX + 64];
  int w = usnprintf(out, sizeof(out), "%s|%s|%d:%d|%lld|%lld", kind, source, n < 0 ? 0 : n,
                    s < 0 ? 0 : s, since, until);
  if (w <= 0 || w >= (int)sizeof(out)) return false;
  state->flood_rep_count++;
  return hub_send_frame(state, CMD_BOT_FLOOD, out, w);
}

bool hub_client_chan_event(bot_state_t *state, const char *chan,
                           const char *action, const char *target,
                           const char *detail) {
  if (!chan || !action || !target)
    return false;
  if (chan[0] != '#' && chan[0] != '&')
    return false;
  bool known = false;
  for (int i = 0; CHAN_EVENT_ACTIONS[i]; i++)
    if (strcmp(action, CHAN_EVENT_ACTIONS[i]) == 0) { known = true; break; }
  if (!known || strlen(chan) >= MAX_CHAN)
    return false;
  if (state->hub_count == 0 || state->hub_fd == -1 || !state->hub_authenticated)
    return false;

  chan_event_lim_t *lim = &state->chan_event;
  time_t now = time(NULL);
  char tgt[CHAN_EVENT_TARGET_MAX + 1], det[CHAN_EVENT_DETAIL_MAX + 1];
  event_clean(tgt, sizeof(tgt), target);
  event_clean(det, sizeof(det), detail ? detail : "");
  if (tgt[0] == '\0')
    return false;

  /* Dedupe key: lower-cased "chan|action|target". */
  chan_event_seen_t *slot = NULL, *oldest = &lim->seen[0];
  char key[sizeof(lim->seen[0].key)];
  int kl = usnprintf(key, sizeof(key), "%s|%s|%s", chan, action, tgt);
  if (kl <= 0 || kl >= (int)sizeof(key))
    return false;
  for (char *p = key; *p; p++)
    *p = (char)tolower((unsigned char)*p);
  for (int i = 0; i < CHAN_EVENT_TRACK; i++) {
    chan_event_seen_t *e = &lim->seen[i];
    if (e->when != 0 && strcmp(e->key, key) == 0) { slot = e; break; }
    if (e->when < oldest->when) oldest = e;
  }
  bool limited = slot && now - slot->when < CHAN_EVENT_DEDUPE_SECS;
  if (!limited) {
    time_t first = lim->window[lim->widx]; /* the oldest of the last N sends */
    limited = (first != 0 && now - first < CHAN_EVENT_WINDOW_SECS);
  }
  if (limited) {
    lim->suppressed++;
    usnprintf(lim->sup_chan, sizeof(lim->sup_chan), "%s", chan);
    usnprintf(lim->sup_action, sizeof(lim->sup_action), "%s", action);
    return false;
  }
  if (!slot) slot = oldest;
  usnprintf(slot->key, sizeof(slot->key), "%s", key);
  slot->when = now;

  char out[MAX_CHAN + 16 + CHAN_EVENT_TARGET_MAX + CHAN_EVENT_DETAIL_MAX + 8];
  int n = usnprintf(out, sizeof(out), "%s|%s|%s|%s", field_esc_tmp(chan), action, tgt, det);
  if (n <= 0 || n >= (int)sizeof(out))
    return false;
  lim->window[lim->widx] = now;
  lim->widx = (lim->widx + 1) % CHAN_EVENT_WINDOW_MAX;
  bool sent = hub_send_frame(state, CMD_CHAN_EVENT, out, n);

  if (sent) chan_event_flush_summary(state, now);
  return sent;
}

/* PURGE|<cutoff>: drop tombstones (unmanaged channels, inactive user and
 * mask records) stamped before cutoff; 0 drops them all.  Orphans go at
 * every purge, as on the hubs: live bans and oper bindings of a channel no
 * one manages, masks whose user is gone (a channel's K| and C| live in its
 * chan_t and go with it).  The hub sends it as
 * its own CMD_CONFIG_DATA frame after the purged full config.  Channel
 * tombstones are merged, not replaced, by a config push, so only this line
 * removes them.  Returns the number of entries dropped (saved when > 0). */
static int hub_client_apply_purge(bot_state_t *state, const char *arg) {
  char *end = NULL;
  errno = 0;
  long long cutoff_val = strtoll(arg, &end, 10);
  if (errno || end == arg || *end != '\0' || cutoff_val < 0) {
    log_message(L_INFO, state, "[HUB] Rejected malformed PURGE line\n");
    return 0;
  }
  time_t cutoff = (time_t)cutoff_val;
  int purged = 0;

  chan_t *c = state->chanlist;
  while (c) {
    chan_t *next = c->next;
    if (!c->is_managed && (cutoff == 0 || c->timestamp < cutoff)) {
      channel_remove(state, c->name);
      purged++;
    }
    c = next;
  }

  for (int i = 0; i < state->user_record_count; i++) {
    if (!state->user_records[i].is_active &&
        (cutoff == 0 || state->user_records[i].timestamp < cutoff)) {
      memmove(&state->user_records[i], &state->user_records[i + 1],
              (size_t)(state->user_record_count - i - 1) * sizeof(user_record_t));
      state->user_record_count--;
      purged++;
      i--;
    }
  }

  for (int i = 0; i < state->mask_record_count; i++) {
    /* a mask whose user is gone is an orphan (irchub purge) */
    bool owned = false;
    for (int u = 0; u < state->user_record_count && !owned; u++)
      owned = strcmp(state->user_records[u].uuid, state->mask_records[i].uuid) == 0;
    if (!owned || (!state->mask_records[i].is_active &&
                   (cutoff == 0 || state->mask_records[i].timestamp < cutoff))) {
      memmove(&state->mask_records[i], &state->mask_records[i + 1],
              (size_t)(state->mask_record_count - i - 1) * sizeof(mask_record_t));
      state->mask_record_count--;
      purged++;
      i--;
    }
  }

  purged += chancfg_purge_bans(state, cutoff);
  /* binding tombstones, and flags / bindings whose user went above (a live
   * user's "*" del stays) */
  purged += access_purge(state, cutoff);

  if (purged > 0) {
    log_message(L_INFO, state, "[HUB] Purged %d tombstoned entries\n", purged);
    config_write_with_state_pass(state);
  }
  return purged;
}

/* A hub config replaces the user / mask / flag / binding tables wholesale;
 * these find a rebuilt record's twin in the copy taken before, so only a
 * real difference counts as an update (and costs a config write).  Every
 * full config re-sends every record: counting them all rewrote the .cnf
 * (a 600k-round KDF) on each push. */
static const user_record_t *saved_user_find(const user_record_t *saved, int n,
                                            const char *uuid) {
  for (int i = 0; i < n; i++)
    if (strcmp(saved[i].uuid, uuid) == 0) return &saved[i];
  return NULL;
}

/* Persisted fields only; last_seen is compared by the caller. */
static bool user_rec_same(const user_record_t *a, const user_record_t *b) {
  return strcmp(a->name, b->name) == 0 &&
         strcmp(a->pubkey_b64, b->pubkey_b64) == 0 &&
         a->has_pubkey == b->has_pubkey && a->type == b->type &&
         a->is_active == b->is_active && a->timestamp == b->timestamp;
}

static const mask_record_t *saved_mask_find(const mask_record_t *saved, int n,
                                            const char *uuid, const char *mask) {
  for (int i = 0; i < n; i++)
    if (strcmp(saved[i].uuid, uuid) == 0 && irc_casecmp(saved[i].mask, mask) == 0)
      return &saved[i];
  return NULL;
}

/* Records that differ from (or are missing in) the saved table, plus saved
 * ones the rebuild dropped. */
static int user_table_changes(const bot_state_t *state, const user_record_t *saved,
                              int n) {
  int changes = 0, matched = 0;
  for (int i = 0; i < state->user_record_count; i++) {
    const user_record_t *u = &state->user_records[i];
    const user_record_t *w = saved_user_find(saved, n, u->uuid);
    if (w) matched++;
    if (!w || !user_rec_same(w, u) || w->last_seen != u->last_seen) changes++;
  }
  return changes + (n - matched);
}

static int mask_table_changes(const bot_state_t *state, const mask_record_t *saved,
                              int n) {
  int changes = 0, matched = 0;
  for (int i = 0; i < state->mask_record_count; i++) {
    const mask_record_t *m = &state->mask_records[i];
    const mask_record_t *w = saved_mask_find(saved, n, m->uuid, m->mask);
    if (w) matched++;
    if (!w || w->is_active != m->is_active || w->timestamp != m->timestamp ||
        w->last_used != m->last_used)
      changes++;
  }
  return changes + (n - matched);
}

static int access_table_changes(const bot_state_t *state,
                                const uflag_record_t *sf, int nf,
                                const uchan_record_t *sc, int nc) {
  int changes = 0, matched = 0;
  for (int i = 0; i < state->uflag_record_count; i++) {
    const uflag_record_t *f = &state->uflag_records[i];
    const uflag_record_t *w = NULL;
    for (int j = 0; j < nf && !w; j++)
      if (strcmp(sf[j].uuid, f->uuid) == 0) w = &sf[j];
    if (w) matched++;
    if (!w || strcmp(w->flags, f->flags) != 0 || w->timestamp != f->timestamp)
      changes++;
  }
  changes += nf - matched;
  matched = 0;
  for (int i = 0; i < state->uchan_record_count; i++) {
    const uchan_record_t *c = &state->uchan_records[i];
    const uchan_record_t *w = NULL;
    for (int j = 0; j < nc && !w; j++)
      if (strcmp(sc[j].uuid, c->uuid) == 0 && irc_casecmp(sc[j].chan, c->chan) == 0)
        w = &sc[j];
    if (w) matched++;
    if (!w || w->is_active != c->is_active || w->timestamp != c->timestamp)
      changes++;
  }
  return changes + (nc - matched);
}

/* c| from the hub, held to HC-14's strictness (review 2026-12-17 RHC-C1):
 * chan|key|modes|op|ts, or chan|key|op|ts (modes 0).  The key may be empty:
 * the hubs write chan|key|modes|op, chan||modes|op and, for a deleted
 * channel, chan||del (hub_storage_update_global_entry), each with |ts.  The
 * op is exactly add or del and every number a strict stamp; anything else
 * (a 3-field line without its stamp, an unknown op) is skipped. */
static bool hub_chan_rec_parse(const char *data, char chan[MAX_CHAN], char key[MAX_KEY],
                               int *modes, char op[8], long long *ts) {
  const char *f[5];
  size_t fl[5];
  int n = 0;
  for (const char *p = data;;) {
    if (n == 5) return false; /* more than five fields */
    const char *bar = strchr(p, '|');
    f[n] = p;
    fl[n] = bar ? (size_t)(bar - p) : strlen(p);
    n++;
    if (!bar) break;
    p = bar + 1;
  }
  if (n != 4 && n != 5) return false;
  int oi = n - 2;
  if (fl[0] == 0 || fl[0] >= MAX_CHAN || fl[1] >= MAX_KEY || fl[oi] != 3 ||
      (memcmp(f[oi], "add", 3) != 0 && memcmp(f[oi], "del", 3) != 0))
    return false;
  long long m = 0;
  if (n == 5 && !stamp_parse(f[2], fl[2], &m)) return false;
  if (!stamp_parse(f[n - 1], fl[n - 1], ts)) return false;
  memcpy(chan, f[0], fl[0]);
  chan[fl[0]] = '\0';
  memcpy(key, f[1], fl[1]);
  key[fl[1]] = '\0';
  memcpy(op, f[oi], 3);
  op[3] = '\0';
  *modes = (int)m;
  return true;
}

static void hub_client_process_config_data(bot_state_t *state, const char *payload) {
  if (!payload) return;
  log_message(L_DEBUG, state, "[HUB-SYNC] Processing config data from hub\n");

  /* Hub is authoritative for user/mask records. Replace rather than merge so
   * the bot always has exactly the hub's current set — no stale or duplicate
   * UUIDs from a previous sync can accumulate. Preserve last_seen/last_used
   * that were updated locally since the last hub push.
   *
   * Only wipe a table when this payload actually carries records of that kind.
   * A payload legitimately lacking a|/o| (or m|) lines — the hub has none, or a
   * partial/other push — must NOT silently empty the in-memory table (which,
   * combined with the updates>0 save-gate below, would diverge RAM from disk).
   * When such lines ARE present the "replace to drop stale UUIDs" semantics
   * still hold, because parsing rebuilds the whole set. */
  bool has_user_lines = false, has_mask_lines = false, has_trust_set = false;
  bool has_access_lines = false, has_pool_lines = false, has_tls_lines = false;
  for (const char *p = payload; *p; ) {
    if ((p[0] == 'a' || p[0] == 'o') && p[1] == '|') has_user_lines = true;
    else if ((p[0] == 'N' || p[0] == 'S' || p[0] == 'R') && p[1] == '|') has_pool_lines = true;
    else if (p[0] == 'J' && p[1] == '|') has_tls_lines = true;
    else if (p[0] == 'm' && p[1] == '|') has_mask_lines = true;
    else if (p[0] == 'u' && (p[1] == 'f' || p[1] == 'c') && p[2] == '|') has_access_lines = true;
    else if (p[0] == 'T' && p[1] == '|') has_trust_set = true;
    const char *nl = strchr(p, '\n');
    if (!nl) break;
    p = nl + 1;
  }

  user_record_t saved_users[MAX_USER_RECORDS];
  mask_record_t saved_masks[MAX_USER_MASKS];
  int saved_user_count = state->user_record_count;
  int saved_mask_count = state->mask_record_count;
  memcpy(saved_users, state->user_records, sizeof(user_record_t) * (size_t)saved_user_count);
  memcpy(saved_masks, state->mask_records, sizeof(mask_record_t) * (size_t)saved_mask_count);
  /* Static like work_buf below: single-threaded, non-reentrant. */
  static uflag_record_t saved_uflags[MAX_USER_FLAGS];
  static uchan_record_t saved_uchans[MAX_CHAN_BINDS];
  int saved_uflag_count = state->uflag_record_count;
  int saved_uchan_count = state->uchan_record_count;
  memcpy(saved_uflags, state->uflag_records, sizeof(uflag_record_t) * (size_t)saved_uflag_count);
  memcpy(saved_uchans, state->uchan_records, sizeof(uchan_record_t) * (size_t)saved_uchan_count);
  if (has_user_lines) state->user_record_count = 0;
  if (has_mask_lines) state->mask_record_count = 0;
  /* N|/S|: the hub sends its whole pool (always with an N|), so
   * it replaces ours; the old text tells whether anything changed. */
  static char pool_before[POOL_RECORDS_MAX], pool_after[POOL_RECORDS_MAX];
  int pool_before_n = 0;
  bool keep_tls = false;
  if (has_pool_lines) {
    pool_before_n = pool_format_lines(state, pool_before, sizeof(pool_before));
    keep_tls = !has_tls_lines && !state->hub_link_v2; /* a 2.5.6 hub never sends J| */
    if (keep_tls) pool_tls_keep_begin(state);
    pool_clear(state);
  }
  /* uf| / uc| (user_flags plan): the hub's set replaces ours like a|/o|/m|. */
  if (has_access_lines) {
    state->uflag_record_count = 0;
    state->uchan_record_count = 0;
  }

  /* Change 5: static, sized to a full config payload so a large hub config is
   * parsed whole (no truncation).  Single-threaded, non-reentrant. */
  /* Sized to the largest frame, not MAX_CONFIG_PAYLOAD: a payload can be up
   * to MAX_HUB_FRAME-33 and must never be cut (review 2026-12-13 HC-10). */
  static char work_buf[MAX_HUB_FRAME];
  size_t work_len = strnlen(payload, sizeof(work_buf) - 1);
  memcpy(work_buf, payload, work_len);
  work_buf[work_len] = '\0';

  /* UUIDs named by this payload's b| lines.  With a T| marker the hub is
   * saying "this is the whole trusted set", and every other trusted bot is
   * dropped after the parse (a deleted or purged bot must lose ~B2 and op
   * trust).  Static like work_buf: single-threaded, non-reentrant. */
  static char listed_uuids[MAX_TRUSTED_BOTS][37];
  int listed_count = 0;
  /* R| / U|: the order's log line waits for the U| after it (2.5.7 HP-1) */
  bool saw_order = false, order_new = false, saw_unplaced = false, unplaced_new = false;

  char *saveptr;
  char *line = strtok_r(work_buf, "\n", &saveptr);
  int updates = 0;

  while (line) {
    if (strlen(line) < 2 || line[0] == '#') {
      line = strtok_r(NULL, "\n", &saveptr);
      continue;
    }

    /* PURGE|<cutoff> is the one line whose type is a word, not a letter:
     * it has to be taken before the "X|" shape check below, which used to
     * drop it (bots never applied a hub purge). */
    if (strncmp(line, "PURGE|", 6) == 0) {
      hub_client_apply_purge(state, line + 6);
      line = strtok_r(NULL, "\n", &saveptr);
      continue;
    }

    /* hm|<ts>|<mask>: our own mask as the hub holds it (the join gate) */
    if (strncmp(line, "hm|", 3) == 0) {
      if (!join_gate_hub_mask(state, line + 3))
        log_message(L_DEBUG, state, "[HUB-SYNC] Malformed hm| record ignored\n");
      line = strtok_r(NULL, "\n", &saveptr);
      continue;
    }

    /* uf| / uc|: admin flags and oper channel bindings (access.c) */
    if (line[0] == 'u' && (line[1] == 'f' || line[1] == 'c') && line[2] == '|') {
      /* counted against the saved tables after the parse */
      if (!access_ingest(state, line[1], line + 3, NULL))
        log_message(L_DEBUG, state, "[HUB-SYNC] Malformed %.2s| record ignored\n", line);
      line = strtok_r(NULL, "\n", &saveptr);
      continue;
    }

    // Parse: type|field1|field2|operation|timestamp
    char type = line[0];
    if (line[1] != '|') {
      line = strtok_r(NULL, "\n", &saveptr);
      continue;
    }

    char *data = line + 2; // Skip "type|"

    switch (type) {
    case 'c': // Channel
    {
      char chan[MAX_CHAN], key[MAX_KEY] = "", op[8];
      long long ts = 0;
      int modes_val = 0;
      bool parsed = hub_chan_rec_parse(data, chan, key, &modes_val, op, &ts);
      if (parsed) field_unescape_inplace(chan);
      if (parsed && !chan_key_valid(key)) {
        /* the one key check (review 2026-12-13 CG-2) */
        log_message(L_INFO, state, "[HUB] Ignoring a c| line with an invalid key for %s\n",
                    chan);
        parsed = false;
      }

      if (parsed) {
        bool is_add = (strcmp(op, "add") == 0);
        chan_t *c = channel_find(state, chan);

        log_message(L_DEBUG, state, "[HUB-SYNC] Channel %s: hub_ts=%lld local_ts=%ld op=%s\n",
                    chan, ts, c ? (long)c->timestamp : 0, op);

        if (!c && is_add) {
          // New channel from hub
          c = channel_add(state, chan);
          if (c) {
            /* c| is existence and the admin's key; its modes field is the
             * hub's copy of K| (the authority, applied when it arrives). */
            usnprintf(c->ckey, sizeof(c->ckey), "%s", key);
            c->modes = (chan_mode_t)(modes_val & (M_K | M_I));
            c->is_managed = true;
            c->timestamp = ts;
            chan_key_refresh(c);
            updates++;
            log_message(L_INFO, state, "[HUB] Added channel: %s\n", chan);
          }
        } else if (c) {
          // Compare timestamps (a same-second del beats an add: lww_accepts)
          if (lww_accepts_ckey((time_t)ts, is_add, key, c->timestamp, c->is_managed, c->ckey)) {
            // Hub has newer data
            usnprintf(c->ckey, sizeof(c->ckey), "%s", key);
            if (c->l_ts == 0) c->modes = (chan_mode_t)(modes_val & (M_K | M_I));
            bool was_managed = c->is_managed;
            c->is_managed = is_add;
            c->timestamp = ts;
            /* what the bots saw goes with a deleted channel (no tombstone) */
            if (!is_add) chan_learned_forget(c);
            chan_key_refresh(c);
            updates++;
            log_message(L_INFO, state, "[HUB] Updated channel: %s (%s)\n", chan,
                        op);
            /* a channel removed takes its oper bindings with it, at the
             * same stamp, as on every hub (user_flags plan U6) */
            if (!is_add) access_chan_cascade(state, chan, (time_t)ts);
            // If channel changed from managed to unmanaged, PART the channel
            if (was_managed && !is_add && c->status == C_IN) {
              log_message(L_INFO, state, "[HUB] Parting channel %s (synced del)\n", chan);
              irc_printf(state, "PART %s :Hub sync\r\n", chan);
              c->status = C_OUT;
            }
            // If channel changed from unmanaged to managed, JOIN the channel
            if (!was_managed && is_add && c->status != C_IN && join_gate_ready(state)) {
              log_message(L_INFO, state, "[HUB] Joining channel %s (synced add)\n", chan);
              if (c->key[0] != '\0') {
                irc_printf(state, "JOIN %s %s\r\n", chan, c->key);
              } else {
                irc_printf(state, "JOIN %s\r\n", chan);
              }
            }
          } else {
            log_message(L_DEBUG, state, "[HUB-SYNC] Rejected channel %s: hub_ts=%lld local_ts=%ld (not newer)\n",
                        chan, ts, (long)c->timestamp);
          }
        } else if (!c && !is_add) {
          log_message(L_DEBUG, state, "[HUB-SYNC] Skipped del for non-existent channel: %s\n", chan);
        }
      }
      secure_wipe(key, sizeof(key));
    } break;

    case 'm': // Usermask record (new: uuid|mask|add/del|last_used|ts)
    {
      char first_m[40] = {0};
      char *pfm = strchr(data, '|');
      if (pfm) { size_t fl=(size_t)(pfm-data); if(fl<sizeof(first_m)){memcpy(first_m,data,fl);first_m[fl]=0;} }
      bool is_new_m = (strlen(first_m)==36 && first_m[8]=='-' && first_m[13]=='-' && first_m[18]=='-' && first_m[23]=='-');
      if (is_new_m) {
        char *p1=strchr(data,'|'), *p2=p1?strchr(p1+1,'|'):NULL;
        char *p3=p2?strchr(p2+1,'|'):NULL, *p4=p3?strchr(p3+1,'|'):NULL;
        if (p1&&p2&&p3&&p4) {
          char uuid[37], mask_s[MAX_MASK_LEN], act[8];
          long long last_used, ts;
          usnprintf(uuid,   sizeof(uuid),   "%.*s",(int)(p1-data),data);
          size_t mask_len = (size_t)(p2 - p1 - 1);
          if (mask_len >= sizeof(mask_s)) {
            log_message(L_INFO, state, "[HUB-SYNC] Ignoring an m| line with an over-long mask\n");
            break;
          }
          memcpy(mask_s, p1 + 1, mask_len);
          mask_s[mask_len] = '\0';
          field_unescape_inplace(mask_s);
          char escaped[MAX_MASK_LEN];
          if (!field_escape(mask_s, escaped, sizeof(escaped))) {
            log_message(L_INFO, state, "[HUB-SYNC] Ignoring an m| line with an over-long mask\n");
            break;
          }
          usnprintf(act,    sizeof(act),    "%.*s",(int)(p3-p2-1),p2+1);
          /* Strict stamps and an exact action word (review 2026-12-13
           * HC-14); a malformed record is skipped, never taken at 0. */
          if (!stamp_parse(p3+1, (size_t)(p4-p3-1), &last_used) ||
              !stamp_parse(p4+1, strcspn(p4+1, "|"), &ts) ||
              (strcmp(act, "add") != 0 && strcmp(act, "del") != 0))
            break;
          bool is_active = (strcmp(act,"add")==0);
          mask_record_t *found_m = NULL;
          for (int mi=0; mi<state->mask_record_count; mi++) {
            if (strcmp(state->mask_records[mi].uuid,uuid)==0 &&
                irc_casecmp(state->mask_records[mi].mask,mask_s)==0) {
              found_m = &state->mask_records[mi]; break;
            }
          }
          if (!found_m && state->mask_record_count < MAX_USER_MASKS) {
            found_m = &state->mask_records[state->mask_record_count++];
            memset(found_m,0,sizeof(*found_m));
            usnprintf(found_m->uuid,sizeof(found_m->uuid),"%s",uuid);
            usnprintf(found_m->mask,sizeof(found_m->mask),"%s",mask_s);
          }
          if (found_m && lww_accepts((time_t)ts, is_active, found_m->timestamp,
                                     found_m->is_active)) {
            found_m->is_active = is_active;
            if (last_used > found_m->last_used) found_m->last_used = last_used;
            found_m->timestamp = ts;
            /* counted after the parse; logged only when it changed */
            const mask_record_t *was = saved_mask_find(saved_masks, saved_mask_count,
                                                       uuid, mask_s);
            if (!was || was->is_active != is_active || was->timestamp != ts)
              log_message(L_INFO, state, "[HUB] Synced mask %s (%s)\n", mask_s, act);
          }
        }
      }
    } break;

    case 'o': // Oper user record  } config_parse_user_line
    case 'a': // Admin user record }
    {
      user_line_t ul;
      if (!config_parse_user_line(data, &ul)) {
        log_message(L_DEBUG, state, "[HUB-SYNC] Malformed %c| record ignored\n",
                    type);
        break;
      }
      user_record_t *found_u = NULL;
      for (int ui = 0; ui < state->user_record_count; ui++) {
        if (strcmp(state->user_records[ui].uuid, ul.uuid) == 0) {
          found_u = &state->user_records[ui]; break;
        }
      }
      if (!found_u && state->user_record_count < MAX_USER_RECORDS) {
        found_u = &state->user_records[state->user_record_count++];
        memset(found_u, 0, sizeof(*found_u));
        memcpy(found_u->uuid, ul.uuid, sizeof(found_u->uuid));
      }
      if (found_u && lww_accepts(ul.timestamp, ul.is_active,
                                 found_u->timestamp, found_u->is_active)) {
        memcpy(found_u->name, ul.name, sizeof(found_u->name));
        /* The hub is authoritative for the key too: a record that arrives
         * keyless leaves the user keyless (cannot authenticate). */
        memcpy(found_u->pubkey_b64, ul.pubkey_b64, sizeof(found_u->pubkey_b64));
        found_u->has_pubkey = ul.has_pubkey;
        found_u->type      = type;
        found_u->is_active = ul.is_active;
        if (ul.last_seen > found_u->last_seen) found_u->last_seen = ul.last_seen;
        found_u->timestamp = ul.timestamp;
        /* counted after the parse; logged only when it changed */
        const user_record_t *was = saved_user_find(saved_users, saved_user_count,
                                                   ul.uuid);
        if (!was || !user_rec_same(was, found_u))
          log_message(L_INFO, state, "[HUB] Synced user %s (%c/%s%s)\n", ul.name,
                      type, ul.is_active ? "add" : "del",
                      ul.has_pubkey ? "" : ", no key");
      }
    } break;

    case 'O': /* Network opt flags pushed by hub: O|<letters>|<ts> */
    {
      char flags[MAX_OPT_FLAGS + 1] = {0};
      long long ts = 0;
      /* The hub sends "O||<ts>" when every flag is cleared.  %[^|] fails on
       * an empty field, so parse that form on its own or a clear never lands
       * and the bot keeps enforcing e.g. opt 'h' after the network dropped it. */
      bool ok = (data[0] == '|')
                    ? (usscanf(data + 1, "%lld", &ts) == 1)
                    : (usscanf(data, "%32[^|]|%lld", flags, &ts) == 2);
      if (ok) {
        char clean[MAX_OPT_FLAGS + 1];
        int w = 0;
        for (int i = 0; flags[i] && w < MAX_OPT_FLAGS; i++) {
          char c = flags[i];
          if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9'))
            clean[w++] = c;
        }
        clean[w] = '\0';
        if (opt_accepts((time_t)ts, clean, state->opt_flags_ts,
                        state->opt_flags)) {
          memcpy(state->opt_flags, clean, (size_t)w + 1);
          state->opt_flags_ts = (ts > 0) ? (time_t)ts : time(NULL);
          log_message(L_INFO, state, "[HUB-SYNC] opt flags updated -> '%s'\n",
                      state->opt_flags);
          updates++;
        }
      }
    } break;

    /* K|: what the bots saw on IRC.  Never existence: chan_learned_ingest
     * takes it only for a channel managed here. */
    case 'K':
      if (chan_learned_ingest(state, data)) {
        updates++;
        log_message(L_DEBUG, state, "[HUB-SYNC] Learned channel state updated\n");
      }
      break;

    /* modes.md records.  Each is bounded and validated in chancfg.c; a line
     * that does not parse is dropped, one this build cannot use is kept. */
    case 'C':
      if (chancfg_apply_c_line(state, data)) {
        updates++;
        log_message(L_DEBUG, state, "[HUB-SYNC] Channel settings updated\n");
      }
      break;
    case 'D':
      if (chancfg_apply_d_line(state, data)) {
        updates++;
        log_message(L_DEBUG, state, "[HUB-SYNC] Network defaults updated\n");
      }
      break;
    case 'B':
      if (chancfg_apply_b_line(state, data)) {
        updates++;
        log_message(L_DEBUG, state, "[HUB-SYNC] Ban record updated\n");
      }
      break;

    case 'b': // Trusted bot: b|mask|uuid|pubkey|ts
    {
      trusted_bot_t in;
      if (!config_parse_bot_line(data, &in)) {
        /* A trust record is never stored truncated — a clipped mask or uuid
         * would silently mis-key every later match — so refuse instead. */
        log_message(L_INFO, state,
                    "[HUB] Rejected malformed/oversized trusted-bot line\n");
        break;
      }
      if (in.uuid[0] && listed_count < MAX_TRUSTED_BOTS)
        memcpy(listed_uuids[listed_count++], in.uuid, sizeof(listed_uuids[0]));

      // Find existing entry: prefer UUID match (handles nick/host changes),
      // fall back to hostmask match.  Also sweep out any duplicate entries
      // for the same UUID so stale masks from previous sessions don't linger.
      int existing_idx = -1;
      if (in.uuid[0] != '\0') {
        for (int i = 0; i < state->trusted_bot_count; i++) {
          if (strcmp(state->trusted_bots[i].uuid, in.uuid) != 0) continue;
          if (existing_idx == -1) {
            existing_idx = i; // keep first match
          } else {
            memmove(&state->trusted_bots[i], &state->trusted_bots[i + 1],
                    (size_t)(state->trusted_bot_count - i - 1) *
                        sizeof(trusted_bot_t));
            state->trusted_bot_count--;
            i--;
          }
        }
      }
      if (existing_idx == -1) {
        for (int i = 0; i < state->trusted_bot_count; i++) {
          if (strcmp(state->trusted_bots[i].mask, in.mask) == 0) {
            existing_idx = i;
            break;
          }
        }
      }

      if (existing_idx != -1) {
        trusted_bot_t *ex = &state->trusted_bots[existing_idx];
        bool key_is_new = in.has_pub &&
            (!ex->has_pub || memcmp(ex->pub, in.pub, HUB_KEY_RAW_LEN) != 0);
        /* ts = max(hostmask ts, key ts) on the hub, so a rekey alone bumps
         * it; the equal-ts case takes a key that arrived after a keyless line
         * under the same hostmask ts. */
        if (in.ts > ex->ts || (in.ts == ex->ts && key_is_new)) {
          if (!in.has_pub && ex->has_pub && strcmp(ex->uuid, in.uuid) == 0) {
            /* A keyless line for a bot whose key we hold: keep the key. */
            in.has_pub = true;
            memcpy(in.pub, ex->pub, HUB_KEY_RAW_LEN);
          }
          *ex = in;
          updates++;
          log_message(L_INFO, state, "[HUB] Updated trusted bot: %s%s\n",
                      in.mask, key_is_new ? " (new key)" : "");
          chanflood_trusted(state, in.mask);
        }
      } else if (state->trusted_bot_count < MAX_TRUSTED_BOTS) {
        state->trusted_bots[state->trusted_bot_count++] = in;
        updates++;
        log_message(L_INFO, state, "[HUB] Added trusted bot: %s%s\n", in.mask,
                    in.has_pub ? "" : " (no key yet)");
        chanflood_trusted(state, in.mask);
      }
    } break;

    case 'T': // T|<count>: end of the hub's complete trusted-bot list (swept below)
      break;

    case 'N': /* N|/S|/R|: the server pool and this bot's order (pool.c) */
    case 'S':
    case 'J': /* J|: a pool server's TLS setting (2.5.7; a 2.5.6 bot logs and skips it) */
    case 'R': {
      if (type == 'N') state->pool_hub_seen = true;
      unsigned int had = state->pool_order_known ? state->pool_order.gen : 0;
      bool knew = state->pool_order_known;
      if (!pool_ingest_line(state, type, data))
        log_message(L_DEBUG, state, "[HUB-SYNC] Malformed %c| record ignored\n", type);
      else if (type == 'R') {
        saw_order = true;
        if (!knew || had != state->pool_order.gen) {
          state->pool_dial_at = 0; /* its turn, not a wait drawn before it */
          order_new = true;        /* logged after the parse, with its U| */
        }
      }
    } break;

    case 'I': /* I|/U| (2.5.7 PL-2, HP-1): volatile, never saved (pool.c) */
    case 'U': {
      bool was_unplaced = state->pool_unplaced, was_known = state->pool_unplaced_known;
      if (!pool_ingest_volatile(state, type, data))
        log_message(L_DEBUG, state, "[HUB-SYNC] Malformed %c| record ignored\n", type);
      else if (type == 'U') {
        saw_unplaced = true;
        unplaced_new = !was_known || was_unplaced != state->pool_unplaced;
      }
    } break;

    default:
      log_message(L_DEBUG, state, "[HUB-SYNC] Unrecognized line type '%c': %s\n", type, line);
      break;
    }

    line = strtok_r(NULL, "\n", &saveptr);
  }

  /* An R| with no U| beside it: a 2.5.6 hub, which never says why. */
  if (saw_order && !saw_unplaced) state->pool_unplaced_known = false;
  if (order_new || (saw_order && unplaced_new && state->pool_order.n == 0)) {
    if (state->pool_order.n == 0)
      log_message(L_INFO, state, "[POOL] Server order from the hub: %s (gen %08x)\n",
                  pool_order_empty_why(state), state->pool_order.gen);
    else
      log_message(L_INFO, state,
                  "[POOL] Server order from the hub: %d server%s, first %s, slot %d of %d (gen %08x)\n",
                  state->pool_order.n, state->pool_order.n == 1 ? "" : "s",
                  state->pool_order.ids[0], state->pool_order.slot + 1, state->pool_order.slots,
                  state->pool_order.gen);
  }

  if (has_trust_set) {
    for (int i = 0; i < state->trusted_bot_count;) {
      const trusted_bot_t *tb = &state->trusted_bots[i];
      bool listed = false;
      for (int j = 0; j < listed_count && !listed; j++)
        listed = tb->uuid[0] && strcmp(listed_uuids[j], tb->uuid) == 0;
      if (listed) {
        i++;
        continue;
      }
      log_message(L_INFO, state,
                  "[HUB] Revoked trusted bot: %s (%s) - no longer registered "
                  "on the hub\n", tb->mask, tb->uuid[0] ? tb->uuid : "no uuid");
      memmove(&state->trusted_bots[i], &state->trusted_bots[i + 1],
              (size_t)(state->trusted_bot_count - i - 1) * sizeof(trusted_bot_t));
      state->trusted_bot_count--;
      memset(&state->trusted_bots[state->trusted_bot_count], 0,
             sizeof(trusted_bot_t));
      updates++;
    }
  }

  /* Flags / bindings of users this payload dropped go; a user it brought
   * without any gets its default (access_migrate). */
  access_prune(state);
  access_migrate(state);

  /* Restore locally-updated last_seen / last_used timestamps that are newer
   * than what the hub sent (e.g. from recent auths not yet flushed to hub),
   * and the runtime-only fields the rebuild zeroed: an unsent CMD_ACTIVITY
   * time and the ~A2K rate limit. */
  for (int i = 0; i < state->user_record_count; i++) {
    user_record_t *u = &state->user_records[i];
    const user_record_t *w = saved_user_find(saved_users, saved_user_count, u->uuid);
    if (!w) continue;
    if (w->last_seen > u->last_seen) u->last_seen = w->last_seen;
    u->act_pending = w->act_pending;
    u->last_auth_reply = w->last_auth_reply;
  }
  for (int i = 0; i < state->mask_record_count; i++) {
    mask_record_t *m = &state->mask_records[i];
    const mask_record_t *w = saved_mask_find(saved_masks, saved_mask_count,
                                             m->uuid, m->mask);
    if (!w) continue;
    if (w->last_used > m->last_used) m->last_used = w->last_used;
    m->act_pending = w->act_pending;
  }

  /* Only what differs from before the replace is an update. */
  updates += user_table_changes(state, saved_users, saved_user_count);
  updates += mask_table_changes(state, saved_masks, saved_mask_count);
  updates += access_table_changes(state, saved_uflags, saved_uflag_count,
                                  saved_uchans, saved_uchan_count);
  if (has_pool_lines) {
    if (keep_tls) pool_tls_keep_end(state);
    int pool_after_n = pool_format_lines(state, pool_after, sizeof(pool_after));
    if (pool_after_n != pool_before_n ||
        (pool_after_n > 0 && memcmp(pool_before, pool_after, (size_t)pool_after_n) != 0)) {
      updates++;
      pool_changed(state);
    }
  }

  if (updates > 0) {
    log_message(L_INFO, state, "[HUB] Applied %d config updates from hub\n",
                updates);
    /* Save locally only — do NOT push back to hub. Hub is authoritative for
     * a|/o|/m| records; echoing them back would create an infinite sync loop. */
    config_write_local_with_state_pass(state);
  } else {
    log_message(L_DEBUG, state, "[HUB-SYNC] No updates applied (all timestamps older or equal)\n");
  }
  /* The hub keeps a pool now: offer the local s| lines once (P|1), and tell
   * it where the IRC link stands. */
  pool_after_hub_config(state);
  pool_link_resend(state);
  /* static: the config it held (keys, hashes) would outlive the call */
  secure_wipe(work_buf, work_len + 1);
}

/* ---- Channel-request election (CMD_CHAN_PROBE / CMD_CHAN_DO) ----------- */

/* NULL when we could do `kind` in `channel` right now, else why not.  Only
 * our own state: in the channel and opped (op/invite/unban/mode/kick/ban), or in it and
 * holding its key (key). */
static const char *chan_elect_cannot(bot_state_t *state, const char *kind,
                                     const char *channel) {
  chan_t *c = channel_find(state, channel);
  if (!c || c->status != C_IN) return "not in channel";
  if (strcmp(kind, "key") == 0) return c->key[0] ? NULL : "no key";
  if (strcmp(kind, "who") == 0) return c->who_done ? NULL : "names not synced";
  if (strcmp(kind, "op") == 0 || strcmp(kind, "invite") == 0 ||
      strcmp(kind, "unban") == 0 || strcmp(kind, "mode") == 0 ||
      strcmp(kind, "kick") == 0 || strcmp(kind, "ban") == 0)
    return c->i_am_opped ? NULL : "not opped";
  return "unknown request";
}

/* RFC 2812 nick characters, any length a network allows up to
 * CHAN_DO_NICK_MAX: the nick goes straight into a MODE / INVITE line. */
static bool chan_do_nick_ok(const char *n) {
  size_t len = strlen(n);
  if (len == 0 || len > CHAN_DO_NICK_MAX || isdigit((unsigned char)n[0]) || n[0] == '-')
    return false;
  for (size_t i = 0; i < len; i++) {
    unsigned char ch = (unsigned char)n[i];
    if (!isalnum(ch) && !strchr("[]\\`_^{}|-", ch)) return false;
  }
  return true;
}

void chan_done_send(bot_state_t *state, const char *id, bool ok, const char *detail) {
  char out[192];
  int n = usnprintf(out, sizeof(out), "%s|%s|%s", id, ok ? "ok" : "fail", detail);
  if (n > 0 && n < (int)sizeof(out)) hub_send_frame(state, CMD_CHAN_DONE, out, n);
}

/* `channel who`: our view of the channel as CMD_CHAN_WHO chunks (the body
 * split anywhere, CHAN_WHO_CHUNK bytes each), then DONE.  bot.h has the
 * body format. */
static void chan_who_send(bot_state_t *state, const char *id, const char *chan) {
  chan_t *c = channel_find(state, chan);
  if (!c) {
    chan_done_send(state, id, false, "not in channel");
    return;
  }
  size_t cap = CHAN_TOPIC_MAX + 2 * MAX_MASK_LEN + 256 +
               (size_t)MAX_ROSTER_SIZE * (MAX_MEMBER_NICK + 2);
  char *body = malloc(cap);
  if (!body) {
    chan_done_send(state, id, false, "out of memory");
    return;
  }
  int len = chanlive_who_body(state, c, body, cap);
  if (len < 0) {
    free(body);
    chan_done_send(state, id, false, "too large");
    return;
  }
  char *frame = malloc(CHAN_WHO_CHUNK + 128);
  if (!frame) {
    free(body);
    chan_done_send(state, id, false, "out of memory");
    return;
  }
  bool sent = true;
  int seq = 0;
  for (int off = 0; sent && (off < len || seq == 0); seq++) {
    int part = len - off > CHAN_WHO_CHUNK ? CHAN_WHO_CHUNK : len - off;
    bool more = off + part < len;
    int n = usnprintf(frame, CHAN_WHO_CHUNK + 128, "%s|%d|%d|", id, seq, more ? 1 : 0);
    if (n <= 0 || n >= 128) { sent = false; break; }
    memcpy(frame + n, body + off, (size_t)part);
    sent = hub_send_frame(state, CMD_CHAN_WHO, frame, n + part);
    off += part;
  }
  free(frame);
  free(body);
  if (!sent) return; /* the link is gone: the hub's timeout answers */
  char note[32];
  usnprintf(note, sizeof(note), "%d nicks", c->roster_count);
  chan_done_send(state, id, true, note);
}

/* We were picked: eid|kind|channel|requester|nick|hostmask.  Re-check (the
 * channel may have changed since the probe), act once, report. */
static void chan_elect_do(bot_state_t *state, const char *payload) {
  char id[64] = "", kind[16] = "", chan[MAX_CHAN] = "", req[64] = "";
  /* the nick may arrive escaped ("|" = %7C): three bytes a character, +1 so a longer one is
   * read whole and refused, never cut */
  char nick[3 * CHAN_DO_NICK_MAX + 2] = "", mask[MAX_MASK_LEN] = "";
  int n = usscanf(payload, "%63[^|]|%15[^|]|%64[^|]|%63[^|]|%118[^|]|%255[^|\r\n]",
                 id, kind, chan, req, nick, mask);
  field_unescape_inplace(chan); /* names travel escaped (plan H3) */
  field_unescape_inplace(nick);
  field_unescape_inplace(mask);
  /* A `mode` job carries no requester / nick: eid|mode|channel is enough.
   * Any other job names who asked (ADMIN, a bot's or a user's uuid); an
   * empty requester is refused by name, never run (2.5.5 D5). */
  char req_f[64];
  if (n == 3 && strcmp(kind, "mode") != 0 && wire_field(payload, 3, req_f, sizeof(req_f)) &&
      !req_f[0]) {
    log_message(L_INFO, state, "[CHANREQ] CHAN_DO %s for %s with no requester: refused\n", kind,
                chan);
    chan_done_send(state, id, false, "refused");
    return;
  }
  if (n < 3 || (n < 4 && strcmp(kind, "mode") != 0)) {
    log_message(L_INFO, state, "[CHANREQ] Malformed CHAN_DO\n");
    return;
  }
  const char *why = chan_elect_cannot(state, kind, chan);
  if (why) {
    chan_done_send(state, id, false, why);
    return;
  }
  if (strcmp(kind, "who") == 0) {
    chan_who_send(state, id, chan);
    return;
  }
  if (strcmp(kind, "op") == 0 || strcmp(kind, "invite") == 0) {
    if (!chan_do_nick_ok(nick)) {
      chan_done_send(state, id, false, "not a valid nick");
      return;
    }
  }
  if (strcmp(kind, "mode") == 0) {
    /* `channel mode`: move the live modes to the stored C| modes + c| key,
     * once.  The MODE lines go through the send queue (packed, paced). */
    chan_t *mc = channel_find(state, chan);
    char note[64];
    if (!mc || chanmode_apply_stored(state, mc, note, sizeof(note)) < 0) {
      chan_done_send(state, id, false, mc ? note : "not in channel");
      return;
    }
    log_message(L_INFO, state, "[CHANREQ] Applied stored modes in %s: %s\n",
                chan, note);
    chan_done_send(state, id, true, state->current_nick);
    return;
  }
  if (strcmp(kind, "kick") == 0 || strcmp(kind, "ban") == 0) {
    /* an admin's channel kick (nick, the reason in the hostmask slot) or
     * ban (the mask in the hostmask slot): sent now, not dealt */
    char detail[96];
    bool ok = strcmp(kind, "kick") == 0
                  ? chanenf_admin_kick(state, chan, nick, mask, detail, sizeof(detail))
                  : mask[0] && chanenf_admin_ban(state, chan, mask, detail, sizeof(detail));
    if (!ok && strcmp(kind, "ban") == 0 && !mask[0]) usnprintf(detail, sizeof(detail), "no mask");
    chan_done_send(state, id, ok, detail);
    return;
  }
  if (strcmp(kind, "op") == 0) {
    chan_t *bc = channel_find(state, chan);
    /* A bot's own op (the requester is a trusted bot): op the nick only when
     * its hostmask here is that same bot -- never a nick someone else holds. */
    if (auth_trusted_bot_by_uuid(state, req)) {
      const char *hm = NULL;
      for (int i = 0; bc && i < bc->roster_count; i++)
        if (irc_casecmp(bc->roster[i].nick, nick) == 0) hm = bc->roster[i].hostmask;
      char who[64] = "";
      if (!hm || !auth_is_trusted_bot(state, hm, who, sizeof(who)) || strcmp(who, req) != 0) {
        log_message(L_INFO, state, "[CHANREQ] Not opping %s in %s: not the requesting bot here\n",
                    nick, chan);
        chan_done_send(state, id, false, "not the requesting bot");
        return;
      }
    }
    /* A person's op (the requester is a user): the nick's mask here must be
     * the one the requesting bot validated, and still one of that user's
     * patterns with rights in the channel.  An admin's console op is the
     * admin's own word ("ADMIN"). */
    if (!auth_trusted_bot_by_uuid(state, req) && strcmp(req, "ADMIN") != 0) {
      const char *hm = NULL;
      for (int i = 0; bc && i < bc->roster_count; i++)
        if (irc_casecmp(bc->roster[i].nick, nick) == 0) hm = bc->roster[i].hostmask;
      if (!mask[0] || !hm || !auth_mask_equal(hm, mask) || !auth_user_live_ok(state, req, hm, chan)) {
        log_message(L_INFO, state, "[CHANREQ] Not opping %s in %s: not the requester here\n",
                    nick, chan);
        chan_done_send(state, id, false, "not the requester");
        return;
      }
    }
    /* +bitch (D12): only an authorised member may hold ops.  The hub knows
     * the users but not the nick's hostmask -- this bot does.  A nick we
     * cannot find is not vouched for either (fail closed). */
    if (bc && chancfg_get(state, bc, CS_BITCH)) {
      bool found = false;
      bool auth = chan_member_authorised(state, bc, nick, &found);
      if (!found || !auth) {
        log_message(L_INFO, state,
                    "[CHANREQ] Not opping %s in %s: +bitch and %s\n", nick,
                    chan, found ? "not authorised" : "not in my roster");
        chan_done_send(state, id, false, "bitch");
        return;
      }
    }
    log_message(L_INFO, state, "[CHANREQ] Opping %s in %s (picked by the hub)\n",
                nick, chan);
    irc_printf(state, "MODE %s +o %s\r\n", chan, nick);
    chan_done_send(state, id, true, "MODE +o sent");
    return;
  }
  chan_req_kind_t k = chan_req_kind_from_token(kind);
  if (k >= CHAN_REQ_KIND_COUNT) {
    chan_done_send(state, id, false, "unknown request");
    return;
  }
  if (k == CHAN_REQ_UNBAN && mask[0] == '\0') {
    chan_done_send(state, id, false, "no hostmask to match");
    return;
  }
  /* An invite goes to the nick only once `WHO <nick>` shows the requester's
   * mask on it: a bot's published mask, or the person's validated one (and
   * still that user's).  DONE follows the check (invite_check_*).  An
   * admin's console invite is the admin's own word. */
  if (k == CHAN_REQ_INVITE && strcmp(req, "ADMIN") != 0) {
    trusted_bot_t *tb = auth_trusted_bot_by_uuid(state, req);
    const char *want = tb ? tb->mask : mask;
    if (!want[0]) {
      chan_done_send(state, id, false, "no hostmask to check");
      return;
    }
    invite_check_start(state, id, chan, nick, want, tb ? "" : req);
    return;
  }
  chan_access_service(state, id, k, chan, req, nick, mask, NULL);
  chan_done_send(state, id, true,
                 k == CHAN_REQ_INVITE  ? "INVITE sent"
                 : k == CHAN_REQ_UNBAN ? "ban list check started"
                                       : "key sent");
}

/* ---- A person's channel request (irchub user_flags plan §5) ------------- */

/* Ask the hub to op / invite / unban a person this bot could not serve
 * itself.  false = no hub link (the caller asks its trusted bots directly). */
bool hub_client_send_user_chan_request(bot_state_t *state, const char *kind, const char *chan,
                                       const char *user_uuid, const char *nick,
                                       const char *mask) {
  if (!state->hub_connected || !state->hub_authenticated || state->hub_fd == -1)
    return false;
  char rid[USER_CHAN_RID_MAX + 1];
  if (!hub_client_new_rid(rid, sizeof(rid))) return false;
  char payload[MAX_BUFFER];
  int n = usnprintf(payload, sizeof(payload), "%s|%s|%s|%s|%s|%s", rid, kind, field_esc_tmp(chan),
                   user_uuid, field_esc_tmp(nick), field_esc_tmp(mask));
  if (n <= 0 || n >= (int)sizeof(payload)) return false;
  /* the oldest slot goes if all are taken */
  user_chan_pending_t *slot = &state->user_chan_pending[0];
  for (int i = 0; i < USER_CHAN_PENDING; i++) {
    user_chan_pending_t *p = &state->user_chan_pending[i];
    if (!p->rid[0]) { slot = p; break; }
    if (p->sent < slot->sent) slot = p;
  }
  if (!hub_send_frame(state, CMD_USER_CHAN_REQUEST, payload, n)) return false;
  memset(slot, 0, sizeof(*slot));
  usnprintf(slot->rid, sizeof(slot->rid), "%s", rid);
  usnprintf(slot->uuid, sizeof(slot->uuid), "%s", user_uuid);
  usnprintf(slot->kind, sizeof(slot->kind), "%s", kind);
  usnprintf(slot->chan, sizeof(slot->chan), "%s", chan);
  usnprintf(slot->nick, sizeof(slot->nick), "%s", nick);
  usnprintf(slot->mask, sizeof(slot->mask), "%s", mask);
  slot->sent = time(NULL);
  log_message(L_INFO, state, "[CHANREQ] Asked the hub to %s %s on %s (rid %s)\n", kind, nick,
              chan, rid);
  return true;
}

/* CMD_USER_CHAN_RESULT: rid|ok|detail or rid|fail|detail -> tell the person. */
static void user_chan_result(bot_state_t *state, const char *payload) {
  char rid[USER_CHAN_RID_MAX + 1] = "", status[8] = "", detail[200] = "";
  if (!payload || usscanf(payload, "%32[^|]|%7[^|]|%199[^\r\n]", rid, status, detail) < 2) return;
  for (int i = 0; i < USER_CHAN_PENDING; i++) {
    user_chan_pending_t *p = &state->user_chan_pending[i];
    if (!p->rid[0] || strcmp(p->rid, rid) != 0) continue;
    bool ok = strcmp(status, "ok") == 0;
    /* the detail is the hub's text: no control bytes reach IRC */
    for (char *c = detail; *c; c++)
      if ((unsigned char)*c < 0x20 || *c == 0x7f) *c = ' ';
    irc_printf(state, "PRIVMSG %s :%s %s: %s%s%s%s\r\n", p->nick, p->kind, p->chan,
               ok ? "done" : "not done", detail[0] ? (ok ? " (" : " - ") : "", detail,
               detail[0] && ok ? ")" : "");
    log_message(L_INFO, state, "[CHANREQ] %s %s on %s: %s %s\n", p->kind, p->nick, p->chan,
                status, detail);
    memset(p, 0, sizeof(*p));
    return;
  }
  /* not a person's: maybe one of our own (op / invite / key / unban) */
  chan_own_result(state, rid, status, detail);
}

/* Requests the hub never answered (the link dropped, or the elected bot
 * never reported): ask the trusted bots directly instead, once. */
void hub_client_user_chan_tick(bot_state_t *state) {
  time_t now = time(NULL);
  for (int i = 0; i < USER_CHAN_PENDING; i++) {
    user_chan_pending_t *p = &state->user_chan_pending[i];
    if (!p->rid[0] || now - p->sent < USER_CHAN_REPLY_WAIT) continue;
    log_message(L_INFO, state, "[CHANREQ] No answer from the hub for %s %s on %s; asking "
                               "the bots directly\n", p->kind, p->nick, p->chan);
    bot_comms_user_chan_fallback(state, p->kind, p->chan, p->nick, p->mask, p->uuid);
    memset(p, 0, sizeof(*p));
  }
}

/* CMD_NET_ID "<hex>|<P|S>" from the hub just authenticated (2.5.5).  A
 * provisional id follows the hub; a sealed one never changes, and a hub
 * naming another id is dropped and skipped for NETID_BOT_RETRY s.  It is the
 * hub's first frame, so nothing of its config has been taken yet. */
static void hub_client_send_irc_src(bot_state_t *state);

static void hub_client_net_id(bot_state_t *state, const char *payload, int len) {
  char hex[NETID_HEX_LEN + 1];
  if (!payload || len != NETID_HEX_LEN + 2 || payload[NETID_HEX_LEN] != '|' ||
      (payload[NETID_HEX_LEN + 1] != 'P' && payload[NETID_HEX_LEN + 1] != 'S'))
    return;
  memcpy(hex, payload, NETID_HEX_LEN);
  hex[NETID_HEX_LEN] = '\0';
  if (!netid_valid(hex)) return;
  bool sealed = payload[NETID_HEX_LEN + 1] == 'S';
  if (state->net_sealed && strcmp(hex, state->net_id) != 0) {
    int i = state->hub_dial_idx;
    log_message(L_INFO, state,
                "[HUB] Hub %s is in network %.8s, this bot in %.8s: link dropped, "
                "trying my other hubs\n",
                state->current_hub[0] ? state->current_hub : "?", hex, state->net_id);
    if (i >= 0 && i < MAX_HUBS) state->hub_net_refused[i] = time(NULL) + NETID_BOT_RETRY;
    usnprintf(state->net_refused_id, sizeof(state->net_refused_id), "%s", hex);
    hub_client_disconnect(state);
    return;
  }
  state->net_refused_logged = 0; /* a hub took us: the next all-refused round logs */
  hub_client_send_irc_src(state);
  if (strcmp(hex, state->net_id) == 0 && state->net_sealed == sealed) return;
  if (strcmp(hex, state->net_id) != 0 || sealed)
    log_message(L_INFO, state, "[HUB] Network id %.8s (%s)\n", hex,
                sealed ? "sealed" : "provisional");
  usnprintf(state->net_id, sizeof(state->net_id), "%s", hex);
  state->net_sealed = sealed;
  state->net_id_ts = time(NULL);
  config_write_local_with_state_pass(state);
}

/* CMD_BOT_IRC_SRC (2.5.5): the address this bot dials IRC from -- its vhost
 * when it is a literal irc_connect binds (an invalid one is ignored there),
 * else "-": the hub groups bots by it for maxperhost.  Sent when the hub's
 * CMD_NET_ID arrives. */
static void hub_client_send_irc_src(bot_state_t *state) {
  char src[sizeof(state->vhost)] = "-";
  if (state->vhost[0] && strcasecmp(state->vhost, "NULL") != 0) {
    unsigned char a[sizeof(struct in6_addr)];
    if (inet_pton(AF_INET, state->vhost, a) == 1 || inet_pton(AF_INET6, state->vhost, a) == 1)
      usnprintf(src, sizeof(src), "%s", state->vhost);
  }
  if (state->hub_authenticated) hub_send_frame(state, CMD_BOT_IRC_SRC, src, (int)strlen(src));
}

/* CMD_NET_HELD from the linked hub (2.5.5): "<addr>/<fp>,..." = the hubs in
 * our list the network does not know, so it holds our config; "" = lifted.
 * Logged once per change. */
static void hub_client_net_held(bot_state_t *state, const char *payload, int len) {
  if (len < 0 || len > HL_VALUE_MAX) return;
  for (int i = 0; i < len; i++)
    if ((unsigned char)payload[i] < 0x20 || (unsigned char)payload[i] > 0x7e) return;
  const char *hub = state->current_hub[0] ? state->current_hub : "?";
  if (len == 0) {
    if (state->net_held)
      log_message(L_INFO, state, "[HUB] Hub %s lifted its hold on this bot's config\n", hub);
    state->net_held = false;
    return;
  }
  if (state->net_held) return;
  state->net_held = true;
  log_message(L_INFO, state,
              "[HUB] Hub %s holds this bot's config: its hub list names %.*s, which "
              "that network does not know -- remove it (-hub) or have an admin "
              "hub add it\n",
              hub, len, payload);
}

static void hub_handle_response(bot_state_t *state, int cmd, char *payload,
                                int payload_len) {
  switch (cmd) {
  case CMD_NET_ID:
    hub_client_net_id(state, payload, payload_len);
    break;

  case CMD_NET_HELD:
    hub_client_net_held(state, payload ? payload : "", payload ? payload_len : 0);
    break;

  case CMD_USER_CHAN_RESULT:
    if (payload && payload_len > 0) {
      payload[payload_len] = '\0';
      user_chan_result(state, payload);
    }
    break;

  case CMD_BOT_TREE:
    hub_client_process_tree(state, payload, payload_len);
    break;

  case CMD_BOT_TREE_DELTA:
    hub_client_process_tree_delta(state, payload, payload_len);
    break;

  case CMD_UPGRADE_STAGE:
    hub_client_handle_upgrade_stage(state, payload);
    break;

  case CMD_CRON_SET:
    updater_cron_set(payload_len == 2 && memcmp(payload, "on", 2) == 0);
    break;

  case CMD_ACTIVITY_REPLY:
    if (payload && payload_len > 0) {
      payload[payload_len] = '\0';
      commands_activity_reply(state, payload);
    }
    break;

  case CMD_CONFIG_PULL:
    log_message(L_INFO, state, "[HUB] Hub requested config sync\n");
    break;

  case CMD_BOT_MOVE: { /* our own uuid: the first server of our order; uuid|entry: that one */
    size_t ul = strlen(state->bot_uuid);
    if (payload && payload_len == (int)ul && memcmp(payload, state->bot_uuid, ul) == 0) {
      pool_move_to_first(state);
    } else if (payload && payload_len == (int)(ul + 1 + POOL_UUID_LEN) &&
               memcmp(payload, state->bot_uuid, ul) == 0 && payload[ul] == '|') {
      char entry[POOL_UUID_LEN + 1];
      memcpy(entry, payload + ul + 1, POOL_UUID_LEN);
      entry[POOL_UUID_LEN] = '\0';
      if (!pool_move_to_entry(state, entry))
        log_message(L_INFO, state, "[POOL] Asked to move to server %s: not one I can dial now\n",
                    entry);
    }
  } break;

  case CMD_BOT_HUB_MOVE: { /* payload: the target hub's Ed25519 key, base64 */
    int dl = 0;
    char key[64];
    if (!payload || payload_len <= 0 || payload_len >= (int)sizeof(key)) break;
    memcpy(key, payload, (size_t)payload_len);
    key[payload_len] = '\0';
    unsigned char *raw = base64_decode(key, &dl);
    /* Two entries can pin one key (the same hub as v4 and [v6]): any of them
     * being the one we are on is "already there", else the first one. */
    int to = -1;
    bool here = false;
    for (int i = 0; raw && dl == 32 && i < state->hub_count; i++)
      if (state->hubs[i].ed_pub_set && CRYPTO_memcmp(state->hubs[i].ed_pub, raw, 32) == 0) {
        if (to < 0) to = i;
        if (i == state->hub_dial_idx) here = true;
      }
    if (raw) free(raw);
    if (to < 0) {
      /* never a hub this bot did not pin itself */
      log_message(L_INFO, state, "[HUB] Asked to move to a hub not in my list; staying\n");
      break;
    }
    if (here) break; /* already there */
    log_message(L_INFO, state, "[HUB] Moving to hub %s (bot move from the hub console)\n",
                state->hubs[to].addr);
    state->hub_move_to = to + 1;
    hub_client_disconnect(state);
    state->last_hub_connect_attempt = 0;
    state->hub_retry_delay = 0;
  } break;

  case CMD_CONFIG_DATA:
    log_message(L_INFO, state, "[HUB] Received config from hub (%d bytes)\n",
                payload_len);
    if (payload && payload_len > 0) {
      /* The text a later CMD_CONFIG_DELTA edits: every full config, never a
       * PURGE line (its own frame, after the purged config). */
      if (!(payload_len >= 6 && memcmp(payload, "PURGE|", 6) == 0)) {
        char *held = malloc((size_t)payload_len + 1);
        if (held) {
          memcpy(held, payload, (size_t)payload_len + 1);
          cfg_text_take(state, held, (size_t)payload_len);
        } else {
          cfg_text_wipe(state); /* hold nothing rather than something stale */
        }
      }
      hub_client_process_config_data(state, payload);
      if (!state->hub_cfg_synced) {
        state->hub_cfg_synced = true; /* the startup gate (HUB_SYNC_WAIT) opens */
        if (!(state->status & S_CONNECTED))
          log_message(L_INFO, state, "[HUB] Config synced from %s\n", state->current_hub);
      }
    }
    break;

  case CMD_CONFIG_DELTA:
    if (payload && payload_len > 0) hub_client_process_config_delta(state, payload, payload_len);
    break;

  case CMD_BOT_KEY_UPDATE:
    /* v3: independent per-bot keys.  The bot's private key must never
     * arrive over the wire — reject any inbound "here's your new priv"
     * attempt from the hub.  Rekey is bot-local (see admin command 'rekey'). */
    log_message(L_INFO, state,
                "[HUB] Rejected CMD_BOT_KEY_UPDATE: per-bot independent keys; "
                "private keys do not cross the wire.\n");
    (void)payload; (void)payload_len;
    break;

  case CMD_CHAN_PROBE:
    /* eid|kind|channel — could we do this right now?  Answered at once from
     * our own channel state; the hub hands the action to one bot that said
     * yes, so a bot that cannot must say no rather than stay quiet. */
    if (payload && payload_len > 0) {
      char p_id[64], p_kind[16], p_chan[MAX_CHAN + 1]; /* one more than a name: a longer one is not cut to fit */
      if (usscanf(payload, "%63[^|]|%15[^|]|%65[^|\r\n]", p_id, p_kind, p_chan) == 3) {
        field_unescape_inplace(p_chan);
        const char *why = chan_elect_cannot(state, p_kind, p_chan);
        char ack[160];
        int n = usnprintf(ack, sizeof(ack), "%s|%d|%s", p_id, why ? 0 : 1,
                         why ? why : "");
        if (n > 0 && n < (int)sizeof(ack))
          hub_send_frame(state, CMD_CHAN_PROBE_ACK, ack, n);
      }
    }
    break;

  case CMD_CHAN_DO:
    /* eid|kind|channel|requester|nick|hostmask — we were picked. */
    if (payload && payload_len > 0)
      chan_elect_do(state, payload);
    break;

  case CMD_CHAN_REPLY:
    /* id|kind|channel|status|data — the answer to something we asked for. */
    if (payload && payload_len > 0) {
      char r_id[64], r_kind[16], r_chan[MAX_CHAN], r_status[16];
      if (usscanf(payload, "%63[^|]|%15[^|]|%64[^|]|%15[^|]", r_id, r_kind,
                 r_chan, r_status) == 4) {
        field_unescape_inplace(r_chan);
        /* The data field is whatever follows the 4th '|', never re-split: a
         * channel key may legitimately contain one. */
        const char *data = "";
        int bars = 0;
        for (const char *p = payload; *p; p++)
          if (*p == '|' && ++bars == 4) {
            data = p + 1;
            break;
          }
        if (chan_req_kind_from_token(r_kind) == CHAN_REQ_KEY &&
            strcmp(r_status, "ok") == 0)
          chan_access_accept_key(state, r_chan, data);
        else
          log_message(L_DEBUG, state,
                      "[DEBUG] [CHANREQ] Reply %s for %s: %s\n", r_kind, r_chan,
                      r_status);
      }
    }
    break;

  case CMD_BOT_MSG:
    if (payload && payload_len > 0) {
      log_message(L_DEBUG, state,
                  "[BOT-COMM] Received relayed bot command via hub (%d bytes)\n",
                  payload_len);
      bot_comms_process_payload(state, payload);
    }
    break;

  case CMD_UPGRADE_PREPARE:
    if (payload && payload_len > 0) hub_client_handle_upgrade_prepare(state, payload);
    break;

  case CMD_UPGRADE_COMMIT:
    if (payload && payload_len > 0) hub_client_handle_upgrade_commit(state, payload);
    break;

  case CMD_UPGRADE_ABORT:
    if (payload && payload_len > 0) hub_client_handle_upgrade_abort(state, payload);
    break;

  case CMD_REKEY_ACK: /* 2.5.7 (CM-4) */
    if (payload && payload_len > 0) rekey_ack(state, payload);
    break;

  case CMD_FLOOD_CLEAR: /* 2.5.7 (BF-3): "<host|user name>" or "*" */
    if (payload && payload_len > 0 && payload_len <= FLOOD_SRC_MAX) {
      payload[payload_len] = '\0';
      botflood_clear(state, payload);
    }
    break;
  }
}

/* Under the async lookup: the dial in flight waits for a name. */
/* The hub's address is resolved: dial it, or the attempt failed. */
static void hub_resolved(bot_state_t *state, const char *host, int gai_err, struct addrinfo *res) {
  if (gai_err != 0) {
    log_message(L_INFO, state, "[HUB] Cannot resolve hub address '%s': %s\n",
                host, gai_err == HUB_RESOLVE_TIMED_OUT ? "the lookup timed out"
                                                       : gai_strerror(gai_err));
    state->hub_connecting = false;
    hub_attempt_failed(state);
    return;
  }
  g_dial_res = g_dial_ai = res;
  hub_dial_next(state);
}

/* The lookup of a hub name in flight: its answer, or its bound. */
static void hub_resolve_poll(bot_state_t *state) {
  int rc = 0;
  struct addrinfo *res = NULL;
  int got = bot_resolve_take(g_dial_rid, &rc, &res);
  if (got == 0) {
    if (time(NULL) - g_dial_rid_started <= BOT_RESOLVE_WAIT_SECS) return;
    bot_resolve_cancel(g_dial_rid);
    rc = HUB_RESOLVE_TIMED_OUT;
  } else if (got < 0) {
    rc = EAI_AGAIN;
  }
  g_dial_rid = 0;
  hub_resolved(state, g_dial_host, rc, rc == 0 ? res : NULL);
}

void hub_client_connect(bot_state_t *state) {
  if (g_dial_rid) {
    hub_resolve_poll(state);
    return;
  }
  if (state->hub_fd != -1 && !state->hub_connected && g_dial_ai) {
    if (time(NULL) - g_dial_started > HUB_DIAL_TIMEOUT) hub_dial_failed(state);
    return;
  }
  if (state->hub_count <= 0 || state->hub_fd != -1 || state->hub_connecting)
    return;
  if (state->bot_uuid[0] == '\0') {
    log_message(L_INFO, state,
                "[HUB] Cannot connect: UUID not set (it is generated at bot "
                "creation — re-run 'ircbot -setup').\n");
    state->last_hub_connect_attempt =
        time(NULL) + 3600; // Don't retry for 1 hour
    return;
  }

  // Validate UUID format (36 chars, dashes in right places)
  if (strlen(state->bot_uuid) != 36 || state->bot_uuid[8] != '-' ||
      state->bot_uuid[13] != '-' || state->bot_uuid[18] != '-' ||
      state->bot_uuid[23] != '-') {
    log_message(L_INFO, state,
                "[HUB] Cannot connect: Invalid UUID format (%s). Re-run "
                "'ircbot -setup' to regenerate identity.\n",
                state->bot_uuid);
    state->last_hub_connect_attempt = time(NULL) + 3600;
    return;
  }

  // Check 2: Bot's own keypair must be present and the right length
  if (state->hub_key[0] == '\0') {
    log_message(
        L_INFO, state,
        "[HUB] Cannot connect: bot keypair not set (generated at creation — "
        "re-run 'ircbot -setup').\n");
    state->last_hub_connect_attempt = time(NULL) + 3600;
    return;
  }

  // Curve25519 combined key is exactly 88 chars base64
  size_t key_len = strlen(state->hub_key);
  if (key_len != COMBINED_KEY_B64) {
    log_message(L_INFO, state,
                "[HUB] Cannot connect: bot key length wrong (%zu chars, need "
                "%d). Re-run 'ircbot -setup' to regenerate identity.\n",
                key_len, COMBINED_KEY_B64);
    state->last_hub_connect_attempt = time(NULL) + 3600;
    return;
  }

  // Check 3: Hub list must have at least one entry
  if (state->hubs[0].addr[0] == '\0') {
    log_message(
        L_INFO, state,
        "[HUB] Cannot connect: No hubs configured. Use '+hub <host:port> "
        "<pubkey>'.\n");
    state->last_hub_connect_attempt = time(NULL) + 3600;
    return;
  }
  time_t now = time(NULL);
  if (now - state->last_hub_connect_attempt < state->hub_retry_delay)
    return;
  state->last_hub_connect_attempt = now;
  state->hub_connecting = true;
  char hub_tmp[256];
  char hub_original[256]; // Save original hub string for later
  int hub_idx = hub_pick(state);
  if (hub_idx < 0) {
    /* 2.5.5: every keyed hub is in another network -- wait for the first
     * skip to end instead of dialing one that refused us */
    time_t soonest = 0;
    for (int i = 0; i < state->hub_count && i < MAX_HUBS; i++)
      if (state->hubs[i].ed_pub_set && state->hub_net_refused[i] > now &&
          (!soonest || state->hub_net_refused[i] < soonest))
        soonest = state->hub_net_refused[i];
    if (soonest) {
      if (!state->net_refused_logged || now - state->net_refused_logged >= NETID_REFUSED_LOG) {
        state->net_refused_logged = now;
        log_message(L_INFO, state,
                    "[HUB] Every hub refuses this bot: they are in network %.8s, this bot "
                    "in %.8s; fix its hub list (-hub) or re-create the bot on the right "
                    "network\n",
                    state->net_refused_id[0] ? state->net_refused_id : "?", state->net_id);
      }
      state->hub_connecting = false;
      state->hub_retry_delay = (int)(soonest - now);
      return;
    }
    hub_idx = rand() % state->hub_count; /* none keyed: says so below */
  }
  state->hub_tried |= 1u << hub_idx;
  state->hub_dial_idx = hub_idx;
  state->hub_retry_delay = HUB_RECONNECT_DELAY; /* until the outcome says otherwise */
  usnprintf(hub_tmp, sizeof(hub_tmp), "%s", state->hubs[hub_idx].addr);
  usnprintf(hub_original, sizeof(hub_original), "%s", hub_tmp);

  /* Load this hub's pinned pubkey so the handshake-verification code (which
   * reads hub_remote_ed_pub) authenticates against the right per-hub key.
   * If the selected hub has no pinned key we refuse: the bot must be able to
   * verify the hub's signature. */
  if (state->hubs[hub_idx].ed_pub_set) {
    memcpy(state->hub_remote_ed_pub, state->hubs[hub_idx].ed_pub, 32);
    state->hub_remote_ed_pub_set = true;
  } else {
    state->hub_remote_ed_pub_set = false;
    log_message(L_INFO, state,
                "[HUB] Cannot connect to %s: no pinned pubkey. Re-add with "
                "'+hub %s <pubkey>'.\n", hub_tmp, hub_tmp);
    state->hub_connecting = false;
    state->last_hub_connect_attempt = time(NULL) + 60;
    return;
  }
  char *p = strrchr(hub_tmp, ':');
  if (!p) {
    log_message(L_INFO, state, "[HUB] Invalid hub address (missing port): %s\n",
                hub_tmp);
    state->hub_connecting = false;
    hub_attempt_failed(state);
    return;
  }
  *p = '\0';
  const char *host = hub_tmp;
  const char *port_str = p + 1;
  /* 2.5.5 H4: "[v6]:port" -- getaddrinfo takes the address without brackets. */
  size_t hl = strlen(hub_tmp);
  if (hl >= 2 && hub_tmp[0] == '[' && hub_tmp[hl - 1] == ']') {
    hub_tmp[hl - 1] = '\0';
    host = hub_tmp + 1;
  }

  usnprintf(g_dial_hub, sizeof(g_dial_hub), "%s", hub_original);
  hub_dial_free();
  /* An address literal is answered at once; a name goes to a resolver thread
   * (bot_resolve.c) and the dial goes on when hub_resolve_poll has its answer. */
  if (bot_resolve_literal(host)) {
    struct addrinfo *res = NULL;
    int gai_err = bot_resolve_numeric(host, port_str, &res);
    hub_resolved(state, host, gai_err, res);
    return;
  }
  g_dial_rid = bot_resolve_start(BOT_RESOLVE_HUB, host, port_str);
  if (!g_dial_rid) {
    hub_resolved(state, host, EAI_AGAIN, NULL);
    return;
  }
  usnprintf(g_dial_host, sizeof(g_dial_host), "%s", host);
  g_dial_rid_started = time(NULL);
}

/* The dial is up: back to a blocking socket (the frame writes stay whole,
 * the reads are MSG_DONTWAIT) and the handshake begins. */
static void hub_dial_up(bot_state_t *state, int sockfd) {
  fcntl(sockfd, F_SETFL, g_dial_flags);
  /* A hub that stops reading must not block send() for ever: a timed-out
   * send comes back short or -1, and hub_seal_frame disconnects on that. */
  struct timeval io_tv = {10, 0};
  (void)setsockopt(sockfd, SOL_SOCKET, SO_SNDTIMEO, &io_tv, sizeof(io_tv));
  (void)setsockopt(sockfd, SOL_SOCKET, SO_RCVTIMEO, &io_tv, sizeof(io_tv));
  hub_dial_free();

  state->hub_fd = sockfd;
  state->hub_connected = true;
  state->hub_link_up_at = time(NULL); /* 2026-12-23 #7: the handshake limits start here, not at the lookup */
  state->hub_authenticated = false;
  auth_state = HUB_AUTH_NONE;
  usnprintf(state->current_hub, sizeof(state->current_hub), "%s", g_dial_hub);

  /* 2.5.7 (HC-1): uuid(36) || nonce(32), unless this hub dropped that frame
   * (a 2.5.6 hub): then the bare uuid, the legacy frame.  The legacy try is
   * spent here; a legacy link that works keeps the hub on it until a restart. */
  hub_auth_nonce_wipe();
  g_auth_answered = g_auth_closed = false;
  int idx = state->hub_dial_idx;
  hub_entry_t *he = (idx >= 0 && idx < state->hub_count && idx < MAX_HUBS)
                        ? &state->hubs[idx] : NULL;
  g_auth_v2 = !he || he->auth_mode == HUB_AUTHMODE_V2;
  if (he && he->auth_mode == HUB_AUTHMODE_LEGACY_TRY)
    he->auth_mode = HUB_AUTHMODE_V2;
  int uuid_len = (int)strnlen(state->bot_uuid, sizeof(state->bot_uuid));
  if (uuid_len != BOT_UUID_TEXT_LEN ||
      (g_auth_v2 && RAND_bytes(g_auth_nonce, BOT_AUTH_NONCE_LEN) != 1)) {
    log_message(L_INFO, state, "[HUB] Cannot start the handshake with %s (%s)\n",
                state->current_hub, uuid_len != BOT_UUID_TEXT_LEN ? "bad bot uuid"
                                                                 : "no random nonce");
    state->hub_connecting = false;
    hub_client_disconnect(state);
    return;
  }
  int body_len = uuid_len + (g_auth_v2 ? BOT_AUTH_NONCE_LEN : 0);
  uint32_t net_len = htonl((uint32_t)body_len);
  unsigned char uuid_frame[4 + BOT_AUTH_V2_FRAME_LEN];
  memcpy(uuid_frame, &net_len, 4);
  memcpy(uuid_frame + 4, state->bot_uuid, (size_t)uuid_len);
  if (g_auth_v2) memcpy(uuid_frame + 4 + uuid_len, g_auth_nonce, BOT_AUTH_NONCE_LEN);
  ssize_t sent = send(state->hub_fd, uuid_frame, (size_t)(4 + body_len), 0);
  secure_wipe(uuid_frame, sizeof(uuid_frame));
  if (sent == 4 + body_len) {
    auth_state = HUB_AUTH_SENT_UUID;
    log_message(L_INFO, state, "[HUB] Connected to %s%s.\n", state->current_hub,
                g_auth_v2 ? "" : " (legacy handshake)");
  } else {
    hub_client_disconnect(state);
  }
  state->hub_connecting = false;
}

static void hub_handle_frame(bot_state_t *state, unsigned char *packet_body,
                             int packet_len);

static void hub_rx_frames(bot_state_t *state);

void hub_client_process(bot_state_t *state) {
  if (state->hub_count == 0 || state->hub_fd == -1 || !state->hub_connected)
    return;
  if (!g_hub_rx && !(g_hub_rx = malloc(HUB_RX_CAP))) {
    hub_client_disconnect(state);
    return;
  }
  bool eof = false;
  while (g_hub_rx_len < HUB_RX_CAP) {
    ssize_t n = recv(state->hub_fd, g_hub_rx + g_hub_rx_len, HUB_RX_CAP - g_hub_rx_len,
                     MSG_DONTWAIT);
    if (n > 0) {
      g_hub_rx_len += (size_t)n;
      continue;
    }
    if (n < 0 && errno == EINTR) continue;
    if (n < 0 && IO_WOULD_BLOCK(errno)) break;
    eof = true; /* the hub closed (or reset) the link */
    break;
  }
  /* Everything one read brings is handled under one send-queue hold, so the
   * MODE lines it causes (a batched election's CMD_CHAN_DOs) leave packed,
   * several changes per line, instead of one each through the burst.  On EOF
   * every complete frame already read is handled first, then the link closes
   * (review RHC-D3). */
  unsigned gen = g_hub_rx_gen;
  bool signed_before = auth_state == HUB_AUTH_SENT_SIGNATURE;
  sendq_hold(state);
  hub_rx_frames(state);
  sendq_release(state);
  if (!eof || gen != g_hub_rx_gen) return;
  /* A close with no partial frame left is "the hub closed it first".  It
   * counts as a refusal only if the hub could have seen our answer: one
   * signed while draining this very read was never delivered. */
  if (g_hub_rx_len == 0 && (signed_before || auth_state != HUB_AUTH_SENT_SIGNATURE))
    g_auth_closed = true;
  hub_client_disconnect(state);
}

static void hub_rx_frames(bot_state_t *state) {
  unsigned gen = g_hub_rx_gen;
  size_t off = 0;
  while (g_hub_rx_len - off >= 4) {
    uint32_t net_len;
    memcpy(&net_len, g_hub_rx + off, 4);
    uint32_t wire_len = ntohl(net_len);
    /* Change 5: a CMD_CONFIG_DATA frame from the hub can exceed MAX_BUFFER at
     * scale — bound by the config-frame ceiling instead of the small wire size. */
    if (wire_len == 0 || wire_len > MAX_HUB_FRAME) {
      hub_client_disconnect(state);
      return;
    }
    if (g_hub_rx_len - off - 4 < wire_len) break; /* the rest is still coming */
    unsigned char *packet_body = malloc(wire_len);
    if (!packet_body) {
      hub_client_disconnect(state);
      return;
    }
    memcpy(packet_body, g_hub_rx + off + 4, wire_len);
    off += 4 + wire_len;
    hub_handle_frame(state, packet_body, (int)wire_len); /* frees packet_body */
    if (gen != g_hub_rx_gen) return; /* the link dropped or was redialled */
  }
  if (off > 0) {
    memmove(g_hub_rx, g_hub_rx + off, g_hub_rx_len - off);
    g_hub_rx_len -= off;
    secure_wipe(g_hub_rx + g_hub_rx_len, off);
  }
}

static void hub_handle_frame(bot_state_t *state, unsigned char *packet_body,
                             int packet_len) {
  if (!state->hub_authenticated) {
    g_auth_answered = true;
    if (auth_state == HUB_AUTH_SENT_UUID) {
      /* v2 layout: challenge(32) || hub_eph_pub(32) || hub_sig(64)    (128 bytes)
       *
       * hub_sig = Ed25519_sign(hub_ed_priv, transcript), transcript
       *   2.5.7 (HC-1, our v2 frame): "irchub-hub-auth-v3|" || bot_uuid || "|"
       *                               || challenge || eph_pub || nonce
       *   legacy frame:               "irchub-hub-auth-v2|" || bot_uuid || "|"
       *                               || challenge || eph_pub
       * Verified against state->hub_remote_ed_pub (required — bot refuses to
       * connect if not set; see hub_client_connect precondition).  A pinned
       * hub whose signature does not cover our nonce fails: no downgrade. */
      if (packet_len != 128) {
        log_message(L_INFO, state,
                    "[HUB] Expected 128-byte v2 challenge, got %d bytes\n",
                    packet_len);
        free(packet_body);
        hub_client_disconnect(state);
        return;
      }
      const unsigned char *challenge   = packet_body;
      const unsigned char *hub_eph_pub = packet_body + 32;

      if (state->hub_remote_ed_pub_set) {
        /* Verify the hub's signature before deriving the session key. */
        const unsigned char *hub_sig = packet_body + 64;

        size_t uuid_len = strlen(state->bot_uuid);
        size_t tlen = 19 + uuid_len + 1 + 32 + 32 + (g_auth_v2 ? BOT_AUTH_NONCE_LEN : 0);
        unsigned char *transcript = malloc(tlen);
        if (!transcript) {
          free(packet_body);
          hub_client_disconnect(state);
          return;
        }
        size_t off = 0;
        memcpy(transcript + off, g_auth_v2 ? "irchub-hub-auth-v3|" : "irchub-hub-auth-v2|", 19);
        off += 19;
        memcpy(transcript + off, state->bot_uuid, uuid_len); off += uuid_len;
        transcript[off++] = '|';
        memcpy(transcript + off, challenge, 32);   off += 32;
        memcpy(transcript + off, hub_eph_pub, 32); off += 32;
        if (g_auth_v2) {
          memcpy(transcript + off, g_auth_nonce, BOT_AUTH_NONCE_LEN);
          off += BOT_AUTH_NONCE_LEN;
        }

        EVP_PKEY *pk = EVP_PKEY_new_raw_public_key(
            EVP_PKEY_ED25519, NULL, state->hub_remote_ed_pub, 32);
        EVP_MD_CTX *md = pk ? EVP_MD_CTX_new() : NULL;
        bool sig_ok = false;
        if (md && EVP_DigestVerifyInit(md, NULL, NULL, NULL, pk) == 1 &&
            EVP_DigestVerify(md, hub_sig, 64, transcript, off) == 1) {
          sig_ok = true;
        }
        if (md) EVP_MD_CTX_free(md);
        if (pk) EVP_PKEY_free(pk);
        memset(transcript, 0, off);
        free(transcript);

        if (!sig_ok) {
          log_message(L_INFO, state,
                      "[HUB] hub %s signature INVALID%s — possible MITM. "
                      "Disconnecting.\n", state->current_hub,
                      g_auth_v2 ? " (it does not cover our nonce)" : "");
          free(packet_body);
          hub_client_disconnect(state);
          return;
        }
        log_message(L_INFO, state, "[HUB] v2 hub signature verified.\n");
      } else {
        /* hub_remote_ed_pub_set is false — no pinned key for this hub.
         * (The connect path normally refuses earlier; this is defensive.)
         * Re-add the hub with its pubkey: '+hub <host:port> <pubkey>'. */
        log_message(L_INFO, state,
                    "[HUB] ERROR: hub pubkey not pinned. "
                    "Re-add with '+hub <host:port> <pubkey>' before "
                    "connecting.\n");
        free(packet_body);
        hub_client_disconnect(state);
        return;
      }

      // Derive session key from X25519 + HKDF before signing
      const unsigned char *nonce = g_auth_v2 ? g_auth_nonce : NULL;
      unsigned char session_key[32];
      if (!x25519_derive_session_key(state, hub_eph_pub, challenge, nonce, session_key)) {
        log_message(L_INFO, state, "[HUB] Failed to derive session key\n");
        free(packet_body);
        hub_client_disconnect(state);
        return;
      }
      memcpy(state->hub_session_key, session_key, 32);
      secure_wipe(session_key, 32);

      // Sign the domain-separated challenge with Ed25519
      unsigned char sig[64];
      bool signed_ok = ed25519_sign_challenge(state, challenge, hub_eph_pub, nonce, sig);
      hub_auth_nonce_wipe(); /* key derived and answer signed: done with it */
      if (!signed_ok) {
        log_message(L_INFO, state, "[HUB] Failed to sign challenge\n");
        free(packet_body);
        hub_client_disconnect(state);
        return;
      }

      // Send 64-byte signature, length-framed
      unsigned char sig_frame[4 + 64];
      uint32_t sig_net_len = htonl(64);
      memcpy(sig_frame, &sig_net_len, 4);
      memcpy(sig_frame + 4, sig, 64);
      if (send(state->hub_fd, sig_frame, 4 + 64, 0) == 4 + 64) {
        auth_state = HUB_AUTH_SENT_SIGNATURE;
        log_message(L_INFO, state, "[HUB] Ed25519 signature sent.\n");
      } else {
        log_message(L_INFO, state, "[HUB] Failed to send signature\n");
        free(packet_body);
        hub_client_disconnect(state);
        return;
      }
    } else if (auth_state == HUB_AUTH_SENT_SIGNATURE) {
      /* The ACK is exactly one sealed byte; it decrypts into ack_pt[8], so a
       * longer frame is refused before decryption, never written past it. */
      if (packet_len == GCM_IV_LEN + 1 + GCM_TAG_LEN) {
        unsigned char ack_tag[GCM_TAG_LEN];
        unsigned char ack_pt[8] = {0};
        memcpy(ack_tag, packet_body + packet_len - GCM_TAG_LEN, GCM_TAG_LEN);
        int ack_pl = crypto_aes_gcm_decrypt(
            packet_body, packet_len - GCM_TAG_LEN,
            state->hub_session_key, ack_pt, ack_tag);
        if (ack_pl == 1 && ack_pt[0] == CMD_BOT_RETIRE) {
          /* Revoked: the hub proved itself (signed challenge, sealed ACK). */
          free(packet_body);
          hub_client_retire(state);
          return;
        }
        if (ack_pl == 1 && ack_pt[0] == 0x01) {
          state->hub_authenticated = true;
          auth_state = HUB_AUTH_COMPLETE;
          state->last_hub_activity = time(NULL);
          state->hub_connect_time = time(NULL);
          state->hub_tried = 0;
          {
            /* 2.5.7 (HC-1): a legacy link keeps the legacy frame for this
             * hub until a restart. */
            int ix = state->hub_dial_idx;
            if (ix >= 0 && ix < state->hub_count && ix < MAX_HUBS)
              state->hubs[ix].auth_mode = g_auth_v2 ? HUB_AUTHMODE_V2 : HUB_AUTHMODE_LEGACY;
          }
          state->hub_link_v2 = g_auth_v2; /* a 2.5.7 hub reads CMD_BOT_FLOOD (BF-3) */
          /* Phase 4: a new hub link — bump the persisted link-order counter
           * before the first presence carries it. */
          hub_client_link_ord_bump(state);
          log_message(L_INFO, state, "[HUB] Authenticated (Curve25519 v2%s)!\n",
                      g_auth_v2 ? ", bot nonce" : ", legacy handshake");
          /* Review 6: first frame on the link; a 2.5.1 hub ignores it. */
          hub_seal_frame(state, CMD_LINK_SEQ, "offer", 5);
          hub_client_push_config(state);
          /* This hub has no presence for us yet, so report unconditionally
           * rather than waiting for the heartbeat's change check. */
          hub_client_send_presence(state, true);
          /* If this process is the product of a hub-driven upgrade, close
           * that run out now that there is a hub to tell. */
          hub_client_report_upgrade_result(state);
          /* Activity reports held while the hub was unreachable. */
          hub_client_send_activity(state);
          rekey_login_ok(state); /* 2.5.7 (CM-4): a pending rekey settles here */
          botflood_report_all(state); /* BF-3: the hub's copy of our ignores */
          if (state->admin_delta_pending) {
            /* After the config push (so the hub already knows our v|).  LWW
             * on the hub: only records changed here since carry a newer
             * timestamp and win; the rest are no-ops. */
            log_message(L_INFO, state, "[HUB] Pushing user/mask changes made "
                                       "while the hub was unreachable\n");
            hub_client_push_admin_delta(state);
          }
        } else {
          log_message(L_INFO, state,
                      "[HUB] v2 ACK decrypt/parse failed (len=%d)\n", ack_pl);
          free(packet_body);
          hub_client_disconnect(state);
          return;
        }
      } else {
        log_message(L_INFO, state, "[HUB] Bad ACK from hub (len=%d)\n", packet_len);
        free(packet_body);
        hub_client_disconnect(state);
        return;
      }
    }
    free(packet_body);
    return;
  }
  state->last_hub_activity = time(NULL);
  /* Change 5: decrypt scratch sized to the largest inbound hub frame.  static
   * (not stack) — the bot is single-threaded and this path is non-reentrant, so
   * a ~200 KB frame needs no oversized stack allocation. */
  static unsigned char plain[MAX_HUB_FRAME];
  unsigned char tag[GCM_TAG_LEN];
  if (packet_len > (GCM_IV_LEN + GCM_TAG_LEN)) {
    memcpy(tag, packet_body + packet_len - GCM_TAG_LEN, GCM_TAG_LEN);
    /* Review 6: on a sequenced link the frame must be the next one. */
    unsigned char aad[HUB_LINK_AAD_LEN];
    bool seq = state->hub_link_rx_seq;
    if (seq) link_aad('H', state->hub_link_rx_ctr, aad);
    int plain_len = crypto_aes_gcm_decrypt_aad(
        packet_body, packet_len - GCM_TAG_LEN, seq ? aad : NULL,
        seq ? HUB_LINK_AAD_LEN : 0, state->hub_session_key, plain, tag);
    if (plain_len <= 0) {
      /* Not a frame of this session in this place: fail secure. */
      log_message(L_INFO, state, "[HUB] Frame from hub failed its tag%s: disconnecting\n",
                  seq ? " (replayed, reordered or forged)" : "");
      free(packet_body);
      hub_client_disconnect(state);
      return;
    }
    if (seq) state->hub_link_rx_ctr++;
    {
      unsigned char cmd = plain[0];

      if (cmd == CMD_LINK_SEQ) {
        /* The hub's "offer" is answered with our "go" (our frames after it
         * are sequenced); its "go" sequences every frame it sends after. */
        if (plain_len >= 5 + 5 && memcmp(plain + 5, "offer", 5) == 0 &&
            !state->hub_link_offered) {
          state->hub_link_offered = true;
          hub_seal_frame(state, CMD_LINK_SEQ, "go", 2);
        } else if (plain_len >= 5 + 2 && memcmp(plain + 5, "go", 2) == 0 &&
                   state->hub_link_offered && !state->hub_link_rx_seq) {
          state->hub_link_rx_seq = true;
          state->hub_link_rx_ctr = 0;
          log_message(L_DEBUG, state, "[HUB] Sequenced link framing on\n");
        }
        secure_wipe(plain, (size_t)plain_len);
        free(packet_body);
        return;
      } else if (hub_link_seq_overdue(state, time(NULL))) {
        /* 2.5.7 (HC-5): any other frame past the deadline on an unsequenced
         * link is not handled */
        secure_wipe(plain, (size_t)plain_len);
        free(packet_body);
        return;
      } else if (cmd == CMD_BOT_RETIRE) {
        /* Empty payload: handled before the payload dispatch below. */
        free(packet_body);
        hub_client_retire(state);
        return;
      } else if (cmd == CMD_PING) {
        /* A hub keepalive may carry "t|<fnv64hex>", the tree we should hold
         * (the check that replaced the periodic whole-tree push), and a
         * "c|<sha256hex>" line, the config text we should hold.
         * Either may be absent; each is its own line. */
        if (plain_len > 5) {
          uint32_t pl_net;
          memcpy(&pl_net, &plain[1], 4);
          int pl = (int)ntohl(pl_net);
          if (pl > 0 && pl <= plain_len - 5 && pl < 160) {
            char tp[160];
            memcpy(tp, &plain[5], (size_t)pl);
            tp[pl] = '\0';
            char *sp = NULL;
            for (char *ln = strtok_r(tp, "\n", &sp); ln; ln = strtok_r(NULL, "\n", &sp)) {
              if (strncmp(ln, "t|", 2) == 0) hub_client_check_tree_hash(state, ln);
              else if (strncmp(ln, "c|", 2) == 0) hub_client_check_config_hash(state, ln + 2);
            }
          }
        }
        // RATE LIMIT: Only respond to ping once per 5 seconds
        time_t now = time(NULL);
        if (now - last_pong_sent >= 5) {
          if (!hub_seal_frame(state, CMD_PING, NULL, 0)) {
            free(packet_body);
            return;
          }
          last_pong_sent = now;
        }
      } else {
        // Extract payload from plain[5...] and call handler
        if (plain_len > 5) {
          uint32_t payload_len_network;
          memcpy(&payload_len_network, &plain[1], 4);
          int payload_len = (int)ntohl(payload_len_network);

          if (payload_len > 0 && payload_len <= (plain_len - 5)) {
            /* Change 5: static, sized to the largest inbound frame (see plain
             * above). payload_len <= plain_len-5 <= MAX_HUB_FRAME-5. */
            static char payload_buf[MAX_HUB_FRAME];
            memcpy(payload_buf, &plain[5], (size_t)payload_len);
            payload_buf[payload_len] = '\0';

            hub_handle_response(state, cmd, payload_buf, payload_len);
            /* both static: wipe what this frame put there (review
             * 2026-10-25 L1) */
            secure_wipe(payload_buf, (size_t)payload_len + 1);
          }
        } else if (plain_len == 5 && cmd == CMD_NET_HELD) {
          /* Empty payload is the hold-lifted word; the generic path skips
           * empty frames (review 2026-12-13 HC-4). */
          uint32_t zl;
          memcpy(&zl, &plain[1], 4);
          if (ntohl(zl) == 0) {
            char empty[1] = {0};
            hub_handle_response(state, cmd, empty, 0);
          }
        }
        secure_wipe(plain, (size_t)plain_len);
      }
    }
  } else {
    /* A post-auth frame too short to hold IV + tag + a command byte is a
     * protocol violation: fail secure (review 2026-12-13 HC-11). */
    log_message(L_INFO, state, "[HUB] Short frame from hub (len=%d): disconnecting\n",
                packet_len);
    free(packet_body);
    hub_client_disconnect(state);
    return;
  }
  free(packet_body);
}

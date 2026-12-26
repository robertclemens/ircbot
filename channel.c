#include "bot.h"
#include "utf8_cut.h"
#include <stdlib.h>
#include <string.h>
#include <strings.h>

chan_t *channel_add(bot_state_t *state, const char *name) {
  if (channel_find(state, name)) {
    return NULL;
  }
  /* A name that is not one channel ("#a,0" -- 0 parts every channel on most
   * servers -- or one with a blank) never reaches a JOIN line. */
  if (!valid_chan_name(name, strlen(name))) {
    log_message(L_INFO, state, "[CHAN] Not a channel name, not added\n");
    return NULL;
  }
  /* A name whose escaped form is over the c| / C| field cap would be written
   * and then dropped at the next load (review RCG-4). */
  char esc_chk[MAX_CHAN];
  if (!field_escape(name, esc_chk, sizeof(esc_chk))) {
    log_message(L_INFO, state, "[CHAN] Name too long once escaped, not added\n");
    return NULL;
  }
  /* The hub holds at most this many channel rows (tombstones included); each
   * chan_t is large, so an uncapped list let one config frame use up memory. */
  if (state->chan_count >= CFG_MAX_CHANNELS) {
    log_message(L_INFO, state, "[CHAN] Channel table full (%d): %s not added\n",
                CFG_MAX_CHANNELS, name);
    return NULL;
  }
  chan_t *new_chan = calloc(1, sizeof(chan_t));
  if (!new_chan)
    handle_fatal_error("calloc failed");

  usnprintf(new_chan->name, MAX_CHAN, "%s", name);
  new_chan->status = C_OUT;
  new_chan->last_join_attempt = 0;
  new_chan->key[0] = '\0';
  new_chan->roster_count = 0;
  new_chan->op_request_pending = false;
  new_chan->last_op_request_time = 0;
  new_chan->op_request_retry_count = 0;
  new_chan->is_managed = true;      // Default to managed (add)
  new_chan->timestamp = time(NULL); // Default to current time
  new_chan->next = NULL;

  if (state->chanlist == NULL) {
    state->chanlist = new_chan;
  } else {
    chan_t *current = state->chanlist;
    while (current->next != NULL) {
      current = current->next;
    }
    current->next = new_chan;
  }
  state->chan_count++;
  return new_chan;
}

bool channel_remove(bot_state_t *state, const char *name) {
  chan_t *current = state->chanlist, *prev = NULL;
  while (current) {
    if (irc_casecmp(current->name, name) == 0) {
      if (prev)
        prev->next = current->next;
      else
        state->chanlist = current->next;
      channel_live_reset(current);
      free(current);
      state->chan_count--;
      return true;
    }
    prev = current;
    current = current->next;
  }
  return false;
}

chan_t *channel_find(const bot_state_t *state, const char *name) {
  for (chan_t *c = state->chanlist; c != NULL; c = c->next) {
    if (irc_casecmp(c->name, name) == 0)
      return c;
  }
  return NULL;
}

void channel_list_destroy(bot_state_t *state) {
  chan_t *current = state->chanlist;
  while (current) {
    chan_t *next = current->next;
    channel_live_reset(current);
    free(current);
    current = next;
  }
  state->chanlist = NULL;
  state->chan_count = 0;
}

void channel_list_reset_status(bot_state_t *state) {
  for (chan_t *c = state->chanlist; c != NULL; c = c->next) {
    c->status = C_OUT;
    c->last_join_attempt = 0;
    c->join_disabled = false;
    c->out_why[0] = '\0';
    c->i_am_opped = false;
    channel_live_reset(c);
    c->op_request_pending = false;
    c->op_request_retry_count = 0;
    /* A reconnect may well have given us a new hostmask, so a ban or key that
     * locked us out before deserves a fresh set of attempts. */
    for (int k = 0; k < CHAN_REQ_KIND_COUNT; k++) {
      c->last_access_request[k] = 0;
      c->access_retry_count[k] = 0;
    }
  }
  for (int i = 0; i < MAX_UNBAN_JOBS; i++)
    state->unban_jobs[i].active = false;
}

/* ---- the join gate (bot.h JOIN_GATE_*) ----------------------------------
 * A hub-linked bot that joins before the other bots hold its displayed mask
 * is, to them, a stranger: a ban or a join-flood trip lands on it.  So no
 * JOIN until the mask is known mesh-wide, as far as this bot can tell. */

void join_gate_irc_up(bot_state_t *state) {
  state->join_gate_since = time(NULL);
  state->join_gate_mask_at = 0;
  state->join_gate_confirm_at = 0;
  state->join_gate_open = false;
}

void join_gate_irc_down(bot_state_t *state) {
  state->join_gate_since = 0;
  state->join_gate_mask_at = 0;
  state->join_gate_confirm_at = 0;
  state->join_gate_open = false;
}

static void join_gate_match(bot_state_t *state, time_t now, bool unchanged) {
  if (!state->join_gate_since || !state->join_gate_mask_at || state->join_gate_confirm_at ||
      !state->hub_mask_known || strcmp(state->hub_mask, state->actual_hostname) != 0)
    return;
  /* A mask the hub held before this session needs no settle: the mesh has it. */
  state->join_gate_confirm_at = unchanged ? now - JOIN_GATE_SETTLE : now;
}

/* Our 352 for this session (mask = actual_hostname now).  pushed: the change
 * already went to the hub.  A mask the hub holds differently but this bot
 * still had from before goes now, or the confirmation never comes. */
void join_gate_own_mask(bot_state_t *state, const char *mask, bool pushed) {
  if (!state->join_gate_since || state->join_gate_mask_at || !mask || !mask[0]) return;
  time_t now = time(NULL);
  state->join_gate_mask_at = now;
  if (state->hub_mask_known && strcmp(state->hub_mask, mask) != 0 && !pushed &&
      state->hub_authenticated) {
    if (state->actual_hostname_ts < now) state->actual_hostname_ts = now;
    hub_client_sync_hostmask(state);
  }
  /* the hub held this exact mask before this session (a fresh process always
   * "changes" from no mask, so pushed says nothing here): the mesh has it */
  join_gate_match(state, now, state->hub_mask_known && strcmp(state->hub_mask, mask) == 0);
}

/* hm|<ts>|<mask>: our mask as the hub holds it ("-" = none).  Sent by 2.5.4+
 * hubs in every config; any other shape is ignored. */
bool join_gate_hub_mask(bot_state_t *state, const char *ts_mask) {
  const char *bar = ts_mask ? strchr(ts_mask, '|') : NULL;
  if (!bar || bar == ts_mask || bar - ts_mask > 20) return false;
  for (const char *p = ts_mask; p < bar; p++)
    if (*p < '0' || *p > '9') return false;
  const char *mask = bar + 1;
  size_t ml = strlen(mask);
  if (ml == 0 || ml >= sizeof(state->hub_mask)) return false;
  bool none = strcmp(mask, "-") == 0;
  if (!none && (!strchr(mask, '!') || !strchr(mask, '@'))) return false;
  state->hub_mask_known = true;
  usnprintf(state->hub_mask, sizeof(state->hub_mask), "%s", none ? "" : mask);
  join_gate_match(state, time(NULL), false);
  return true;
}

void join_gate_hub_down(bot_state_t *state) {
  state->hub_mask_known = false;
  state->hub_mask[0] = '\0';
}

bool join_gate_ready(bot_state_t *state) {
  if (state->join_gate_open || !state->join_gate_since) return true;
  time_t now = time(NULL);
  const char *why = NULL;
  if (state->hub_count == 0 || !state->hub_authenticated)
    why = "no hub link";
  else if (now - state->join_gate_since >= JOIN_GATE_MAX)
    why = state->join_gate_mask_at ? "the hub never confirmed it, joining anyway"
                                   : "no WHO answer for it, joining anyway";
  else if (!state->hub_cfg_synced || !state->join_gate_mask_at)
    return false;
  else if (state->hub_mask_known) {
    if (!state->join_gate_confirm_at || now - state->join_gate_confirm_at < JOIN_GATE_SETTLE)
      return false;
    why = "known to the hub";
  } else {
    if (now - state->join_gate_mask_at < JOIN_GATE_SETTLE) return false;
    why = "hub sends no confirmation, settled";
  }
  state->join_gate_open = true;
  log_message(L_INFO, state, "[JOIN] Hostmask %s: %s, %ld s after connect: joining channels\n",
              state->actual_hostname[0] ? state->actual_hostname : "(unknown)", why,
              (long)(now - state->join_gate_since));
  return true;
}

/* ---- CMD_BOT_CHAN_STATE (bot.h CHAN_STATE_*) -----------------------------
 * The list rebuilt every tick and sent only when it changed, at most once
 * per CHAN_STATE_DEBOUNCE: every join, part, op, kick and refusal shows up
 * without a hook at each.  A list that does not fit ends ",~N" (N more; no
 * channel name starts with '~'). */

static const char *chan_state_token(bot_state_t *state, const chan_t *c, char *out, size_t cap) {
  if (c->status == C_IN) {
    char mark[2] = "";
    if (c->i_am_opped) {
      mark[0] = '@';
    } else {
      for (int i = 0; i < c->roster_count; i++) {
        if (irc_casecmp(c->roster[i].nick, state->current_nick) != 0) continue;
        mark[0] = c->roster[i].is_halfop ? '%' : c->roster[i].is_voice ? '+' : '\0';
        break;
      }
    }
    usnprintf(out, cap, "%s%s", mark, field_esc_tmp(c->name));
    return out;
  }
  const char *why = !(state->status & S_AUTHED) ? "noirc"
                    : c->join_disabled           ? "disabled"
                    : !(state->join_gate_open || !state->join_gate_since) ? "gate"
                    : c->out_why[0]              ? c->out_why
                                                 : "joining";
  usnprintf(out, cap, "-%s:%s", field_esc_tmp(c->name), why);
  return out;
}

void chan_state_hub_down(bot_state_t *state) {
  if (state->chan_state_sent) state->chan_state_sent[0] = '\0';
  state->chan_state_sent_at = 0;
}

void chan_state_tick(bot_state_t *state) {
  pool_link_resend(state); /* the 005 NETWORK= lands after the "up" note */
  if (!state->hub_authenticated || !state->pool_hub_seen) return;
  time_t now = time(NULL);
  if (state->chan_state_sent_at && now - state->chan_state_sent_at < CHAN_STATE_DEBOUNCE) return;
  if (!state->chan_state_sent) {
    state->chan_state_sent = calloc(1, BOT_CHAN_STATE_MAX);
    if (!state->chan_state_sent) return;
  }
  static char buf[BOT_CHAN_STATE_MAX];
  size_t len = 0;
  int left = 0;
  buf[0] = '\0';
  for (chan_t *c = state->chanlist; c != NULL; c = c->next) {
    if (!c->is_managed) continue;
    char tok[3 * MAX_CHAN + CHAN_STATE_WHY_MAX + 3]; /* an escaped name is up to 3x (CH-1) */
    chan_state_token(state, c, tok, sizeof(tok));
    size_t tl = strlen(tok);
    /* room for this token, its comma and a ",…+NNN" tail */
    if (left || len + tl + 1 + 12 >= sizeof(buf)) {
      left++;
      continue;
    }
    if (len) buf[len++] = ',';
    memcpy(buf + len, tok, tl + 1);
    len += tl;
  }
  if (left) usnprintf(buf + len, sizeof(buf) - len, "%s~%d", len ? "," : "", left);
  if (state->chan_state_sent_at && strcmp(buf, state->chan_state_sent) == 0) return;
  if (hub_client_send_chan_state(state, buf)) {
    usnprintf(state->chan_state_sent, BOT_CHAN_STATE_MAX, "%s", buf);
    state->chan_state_sent_at = now;
  }
}

void channel_manager_check_joins(bot_state_t *state) {
  chan_state_tick(state);
  if (!(state->status & S_AUTHED))
    return;
  /* No channel before the NETWORK= check says this is the right network. */
  if (!netcheck_passed(state))
    return;

  time_t now = time(NULL);
  /* Close out ban-list walks whose 368 never arrived. */
  chan_unban_expire(state);
  if (!join_gate_ready(state))
    return;

  for (chan_t *c = state->chanlist; c != NULL; c = c->next) {
    // Skip tombstoned/deleted channels and channels blocked by 405
    if (!c->is_managed || c->join_disabled)
      continue;

    if (c->status != C_IN && (now - c->last_join_attempt > JOIN_RETRY_TIME)) {
      if (c->key[0] != '\0') {
        irc_printf(state, "JOIN %s %s\r\n", c->name, c->key);
      } else {
        irc_printf(state, "JOIN %s\r\n", c->name);
      }
      c->last_join_attempt = now;
      continue;
    }
    if (c->status == C_IN) {
      if (c->i_am_opped) {
        c->op_request_pending = false;
        c->op_request_retry_count = 0;
        // No periodic WHO while opped: nothing reads the roster until we are
        // deopped, and the MODE -o handler re-reads the channel then.
        continue;
      }
      bool should_refresh = false;
      if (c->roster_count == 0 && (now - c->last_who_request > 30)) {
        log_message(L_DEBUG, state,
                    "[DEBUG] No roster for %s. Requesting WHO.\n", c->name);
        should_refresh = true;
      } else if (now - c->last_who_request > ROSTER_REFRESH_INTERVAL) {
        log_message(L_DEBUG, state,
                    "[DEBUG] Periodic roster refresh for %s (not opped).\n",
                    c->name);
        should_refresh = true;
      } else if (c->op_request_pending &&
                 (now - c->last_op_request_time > 60) &&
                 c->op_request_retry_count < 5) {
        log_message(L_DEBUG, state,
                    "[DEBUG] Op request timeout in %s. Refreshing to retry.\n",
                    c->name);
        should_refresh = true;
        c->op_request_pending = false;
      }
      if (should_refresh) {
        c->roster_count = 0;
        irc_printf(state, "WHO %s\r\n", c->name);
        c->last_who_request = now;
      }
    }
  }
}

/* ===================== Channel-access requests =============================
 * Getting back into a managed channel we are locked out of: 474 (banned),
 * 473 (invite-only) and 475 (bad key) each raise a request that the hub mesh
 * fans out to the other bots.  With no hub up we fall back to a sealed ~B2
 * PRIVMSG aimed at one trusted bot per attempt -- round-robin rather than a
 * broadcast, so a network of N bots does not answer every lockout N times.
 *
 * Nothing here trusts the requester for anything that matters: the hub fills
 * in the nick and hostmask from its own records, and a bot servicing an unban
 * removes only ban masks that actually match that hostmask.
 * ========================================================================= */

static const char *const chan_req_tokens[CHAN_REQ_KIND_COUNT] = {
    CHAN_REQ_TOK_UNBAN, CHAN_REQ_TOK_INVITE, CHAN_REQ_TOK_KEY};

const char *chan_req_kind_token(chan_req_kind_t kind) {
  if (kind < 0 || kind >= CHAN_REQ_KIND_COUNT)
    return "";
  return chan_req_tokens[kind];
}

chan_req_kind_t chan_req_kind_from_token(const char *tok) {
  if (!tok)
    return CHAN_REQ_KIND_COUNT;
  for (int i = 0; i < CHAN_REQ_KIND_COUNT; i++)
    if (strcasecmp(tok, chan_req_tokens[i]) == 0)
      return (chan_req_kind_t)i;
  return CHAN_REQ_KIND_COUNT;
}

/* One trusted bot per attempt, advancing each time so a bot that is offline
 * or unhelpful does not absorb every retry.  Returns false when the roster is
 * empty or none of the entries yields a usable nick.  why: logged; irc_only:
 * PRIVMSG even with a hub link (a failback because the hub did not get it
 * done). */
static bool chan_access_fallback(bot_state_t *state, chan_req_kind_t kind,
                                 const char *channel, const char *why, bool irc_only) {
  if (state->trusted_bot_count <= 0)
    return false;

  for (int tried = 0; tried < state->trusted_bot_count; tried++) {
    int idx = state->chan_req_fallback_idx % state->trusted_bot_count;
    state->chan_req_fallback_idx = (idx + 1) % state->trusted_bot_count;

    char tb_nick[MAX_NICK];
    auth_trusted_bot_nick(&state->trusted_bots[idx], tb_nick);
    /* a standalone bot's admin pattern ("bot*!*@h") is not a nick (AU-1) */
    if (tb_nick[0] == '\0' || strpbrk(tb_nick, "*?"))
      continue;
    /* Our own record may be in the roster; asking ourselves achieves nothing. */
    if (state->current_nick[0] != '\0' &&
        irc_casecmp(tb_nick, state->current_nick) == 0)
      continue;

    void (*send)(bot_state_t *, const char *, const char *, ...) =
        irc_only ? bot_comms_send_command_irc : bot_comms_send_command;
    switch (kind) {
    case CHAN_REQ_UNBAN:
      send(state, tb_nick, "UNBAN %s", channel);
      break;
    case CHAN_REQ_INVITE:
      /* Nothing to invite without a nick the server has accepted. */
      if (state->current_nick[0] == '\0')
        return false;
      send(state, tb_nick, "INVITE %s %s", channel, state->current_nick);
      break;
    case CHAN_REQ_KEY:
      send(state, tb_nick, "KEY %s", channel);
      break;
    default:
      return false;
    }
    log_message(L_INFO, state, "[B2-FAILBACK] %s for %s via %s (%s)\n",
                chan_req_kind_token(kind), channel, tb_nick, why);
    return true;
  }
  return false;
}

bool chan_access_request(bot_state_t *state, chan_t *chan,
                         chan_req_kind_t kind) {
  if (!chan || kind < 0 || kind >= CHAN_REQ_KIND_COUNT)
    return false;
  if (!chan->is_managed || chan->join_disabled)
    return false;
  if (!(state->status & S_AUTHED))
    return false;

  time_t now = time(NULL);

  /* Long quiet spell clears the retry count so a channel that locked us out
   * hours ago is chased again rather than being written off for the session. */
  if (chan->access_retry_count[kind] >= CHAN_REQUEST_MAX_RETRIES) {
    if (now - chan->last_access_request[kind] > CHAN_REQUEST_COOLOFF) {
      chan->access_retry_count[kind] = 0;
    } else {
      return false;
    }
  }
  if (chan->last_access_request[kind] != 0 &&
      now - chan->last_access_request[kind] < CHAN_REQUEST_RETRY_TIME)
    return false;
  /* Global spacing: a bot rejoining after a netsplit can trip 473/474/475 on
   * many channels in the same second. */
  if (now - state->last_chan_request_sent < CHAN_REQUEST_MIN_INTERVAL)
    return false;

  /* Every request carries a rid the hub answers (2.5.5 D1); a RAND failure
   * sends nothing and the ~B2 failback runs. */
  char rid[USER_CHAN_RID_MAX + 1] = "";
  bool sent = hub_client_new_rid(rid, sizeof(rid)) &&
              hub_client_send_chan_request(state, chan_req_kind_token(kind), chan->name, rid);
  if (sent) {
    usnprintf(chan->own_rid[kind], sizeof(chan->own_rid[kind]), "%s", rid);
    chan->own_sent[kind] = now;
  } else {
    sent = chan_access_fallback(state, kind, chan->name, "no hub", false);
  }
  if (!sent)
    return false;

  chan->last_access_request[kind] = now;
  chan->access_retry_count[kind]++;
  state->last_chan_request_sent = now;
  return true;
}

/* ---- Our own requests: the hub's answer, or ~B2 when there is none ------ */

static const char *own_slot_word(int slot) {
  return slot == OWN_REQ_OP ? "op" : chan_req_kind_token((chan_req_kind_t)slot);
}

/* op over IRC: a trusted bot this bot sees opped in the channel. */
static bool own_op_b2(bot_state_t *state, chan_t *c, const char *why) {
  roster_entry_t *helpers[MAX_ROSTER_SIZE];
  int n = 0;
  for (int i = 0; i < c->roster_count; i++) {
    roster_entry_t *r = &c->roster[i];
    if (r->is_op && auth_is_trusted_bot(state, r->hostmask, NULL, 0) && n < MAX_ROSTER_SIZE)
      helpers[n++] = r;
  }
  if (n == 0) {
    log_message(L_INFO, state, "[B2-FAILBACK] op for %s: no trusted bot opped here (%s)\n",
                c->name, why);
    return false;
  }
  roster_entry_t *h = helpers[rand() % n];
  log_message(L_INFO, state, "[B2-FAILBACK] op for %s via %s (%s)\n", c->name, h->nick, why);
  bot_comms_send_to_host_irc(state, h->hostmask, h->nick, "OPME %s", c->name);
  return true;
}

/* The hub did not get it done (none / silent / failed): ask over IRC now.
 * Nothing if it already worked. */
void chan_own_failback(bot_state_t *state, chan_t *c, int slot, const char *why) {
  if (!c || slot < 0 || slot >= OWN_REQ_SLOTS) return;
  c->own_sent[slot] = 0;
  c->own_rid[slot][0] = '\0';
  if (slot == OWN_REQ_OP) {
    if (c->status == C_IN && !c->i_am_opped) own_op_b2(state, c, why);
    return;
  }
  if (c->status != C_IN)
    chan_access_fallback(state, (chan_req_kind_t)slot, c->name, why, true);
}

/* CMD_USER_CHAN_RESULT for a rid of ours: ok -- done; denied -- policy, no
 * ~B2 around it; none (anything else) -- nobody on a hub could: ~B2. */
bool chan_own_result(bot_state_t *state, const char *rid, const char *status,
                     const char *detail) {
  if (!rid || !rid[0]) return false;
  for (chan_t *c = state->chanlist; c != NULL; c = c->next)
    for (int s = 0; s < OWN_REQ_SLOTS; s++) {
      if (!c->own_sent[s] || strcmp(c->own_rid[s], rid) != 0) continue;
      char d[200];
      usnprintf(d, sizeof(d), "%s", detail ? detail : "");
      for (char *p = d; *p; p++)
        if ((unsigned char)*p < 0x20 || *p == 0x7f) *p = ' ';
      if (strcmp(status, "ok") == 0 || strcmp(status, "denied") == 0) {
        log_message(L_INFO, state, "[CHANREQ] %s for %s: %s%s%s\n", own_slot_word(s), c->name,
                    strcmp(status, "ok") == 0 ? "done" : "denied, not asking over IRC",
                    d[0] ? " - " : "", d);
        c->own_sent[s] = 0;
        c->own_rid[s][0] = '\0';
      } else {
        char why[240];
        usnprintf(why, sizeof(why), "hub: %.*s", uprec(d[0] ? d : status, 200), d[0] ? d : status);
        chan_own_failback(state, c, s, why);
      }
      return true;
    }
  return false;
}

/* Each second: a request that worked is dropped quietly; one the hub left
 * unanswered past its wait goes over IRC. */
void chan_own_tick(bot_state_t *state) {
  time_t now = time(NULL);
  for (chan_t *c = state->chanlist; c != NULL; c = c->next)
    for (int s = 0; s < OWN_REQ_SLOTS; s++) {
      if (!c->own_sent[s]) continue;
      bool done = s == OWN_REQ_OP ? (c->status == C_IN && c->i_am_opped) : c->status == C_IN;
      if (done) {
        c->own_sent[s] = 0;
        c->own_rid[s][0] = '\0';
        continue;
      }
      int wait = s == OWN_REQ_OP ? OWN_REQ_WAIT_OP : OWN_REQ_WAIT_CHAN;
      if (now - c->own_sent[s] < wait) continue;
      chan_own_failback(state, c, s, "no answer from the hub");
    }
}

/* Our own op through the hub's election.  False: not sent (no hub link, or
 * no rid) -- the caller asks over IRC. */
bool chan_own_op_request(bot_state_t *state, chan_t *c) {
  char rid[USER_CHAN_RID_MAX + 1];
  if (!hub_client_new_rid(rid, sizeof(rid))) return false;
  if (!hub_client_send_chan_request(state, "op", c->name, rid)) return false;
  usnprintf(c->own_rid[OWN_REQ_OP], sizeof(c->own_rid[OWN_REQ_OP]), "%s", rid);
  c->own_sent[OWN_REQ_OP] = time(NULL);
  return true;
}

/* ---- An invite only for the mask the request was for ------------------- */

/* The nick is outside the channel, so its mask comes from `WHO <nick>`: the
 * 352 carries the nick!ident@host every client is shown (request_own_hostmask
 * explains why not USERHOST).  id "" = a ~B2 invite. */
void invite_check_start(bot_state_t *state, const char *id, const char *chan, const char *nick,
                        const char *mask, const char *user) {
  if (!nick || !is_rfc_nick(nick) || strlen(nick) >= MAX_MEMBER_NICK) {
    log_message(L_INFO, state, "[INVITE] Not inviting: not a nick\n");
    if (id && id[0]) chan_done_send(state, id, false, "bad nick");
    return;
  }
  invite_check_t *slot = NULL;
  for (int i = 0; i < INVITE_CHECKS && !slot; i++)
    if (!state->invite_checks[i].active) slot = &state->invite_checks[i];
  if (!slot) {
    log_message(L_INFO, state, "[INVITE] Too many invite checks in flight; not inviting %s\n",
                nick);
    if (id && id[0]) chan_done_send(state, id, false, "busy");
    return;
  }
  memset(slot, 0, sizeof(*slot));
  slot->active = true;
  usnprintf(slot->id, sizeof(slot->id), "%s", id ? id : "");
  usnprintf(slot->chan, sizeof(slot->chan), "%s", chan);
  usnprintf(slot->nick, sizeof(slot->nick), "%s", nick);
  usnprintf(slot->mask, sizeof(slot->mask), "%s", mask);
  usnprintf(slot->user, sizeof(slot->user), "%s", user ? user : "");
  slot->sent = time(NULL);
  irc_printf(state, "WHO %s\r\n", nick);
}

static void invite_check_close(bot_state_t *state, invite_check_t *k, bool ok, const char *why) {
  if (ok) {
    log_message(L_INFO, state, "[INVITE] Inviting %s into %s (%s checked)\n", k->nick, k->chan,
                k->mask);
    irc_printf(state, "INVITE %s %s\r\n", k->nick, k->chan);
  } else {
    log_message(L_INFO, state, "[INVITE] Not inviting %s into %s: %s\n", k->nick, k->chan, why);
  }
  if (k->id[0]) chan_done_send(state, k->id, ok, ok ? "INVITE sent" : why);
  memset(k, 0, sizeof(*k));
}

/* A 352: the live mask of a nick we may be about to invite. */
void invite_check_who(bot_state_t *state, const char *nick, const char *ident, const char *host) {
  char live[MAX_MASK_LEN];
  if (usnprintf(live, sizeof(live), "%s!%s@%s", nick, ident, host) >= (int)sizeof(live)) return;
  for (int i = 0; i < INVITE_CHECKS; i++) {
    invite_check_t *k = &state->invite_checks[i];
    if (!k->active || irc_casecmp(k->nick, nick) != 0) continue;
    chan_t *c = channel_find(state, k->chan);
    if (!c || c->status != C_IN || !c->i_am_opped)
      invite_check_close(state, k, false, "not opped there");
    else if (k->user[0] ? !auth_mask_equal(live, k->mask) : !auth_bot_mask_ok(state, k->mask, live))
      invite_check_close(state, k, false, "the nick is not the requester now");
    else if (k->user[0] && !auth_user_live_ok(state, k->user, live, k->chan))
      invite_check_close(state, k, false, "the user's masks do not cover it");
    else
      invite_check_close(state, k, true, "");
  }
}

/* The 315 after it: a nick no 352 answered for is not on IRC. */
void invite_check_end(bot_state_t *state, const char *nick) {
  for (int i = 0; i < INVITE_CHECKS; i++) {
    invite_check_t *k = &state->invite_checks[i];
    if (k->active && irc_casecmp(k->nick, nick) == 0)
      invite_check_close(state, k, false, "the nick is not on IRC");
  }
}

void invite_check_tick(bot_state_t *state) {
  time_t now = time(NULL);
  for (int i = 0; i < INVITE_CHECKS; i++) {
    invite_check_t *k = &state->invite_checks[i];
    if (k->active && now - k->sent >= INVITE_CHECK_WAIT)
      invite_check_close(state, k, false, "no WHO answer");
  }
}

/* ---- Servicing a request another bot made of us ------------------------- */

static unban_job_t *unban_job_find(bot_state_t *state, const char *channel) {
  for (int i = 0; i < MAX_UNBAN_JOBS; i++)
    if (state->unban_jobs[i].active &&
        irc_casecmp(state->unban_jobs[i].channel, channel) == 0)
      return &state->unban_jobs[i];
  return NULL;
}

void chan_unban_expire(bot_state_t *state) {
  time_t now = time(NULL);
  for (int i = 0; i < MAX_UNBAN_JOBS; i++) {
    unban_job_t *j = &state->unban_jobs[i];
    if (j->active && now - j->started > UNBAN_JOB_TTL) {
      log_message(L_DEBUG, state,
                  "[DEBUG] [UNBAN] Ban list for %s never closed; job dropped\n",
                  j->channel);
      j->active = false;
    }
  }
}

/* Raise a job and ask the server for the ban list.  Collapsing onto an
 * existing job for the same channel keeps a burst of requests to one walk. */
static bool unban_job_start(bot_state_t *state, const char *channel,
                            const char *hostmask) {
  chan_unban_expire(state);
  if (unban_job_find(state, channel))
    return false;

  for (int i = 0; i < MAX_UNBAN_JOBS; i++) {
    unban_job_t *j = &state->unban_jobs[i];
    if (j->active)
      continue;
    usnprintf(j->channel, sizeof(j->channel), "%s", channel);
    usnprintf(j->hostmask, sizeof(j->hostmask), "%s", hostmask);
    j->started = time(NULL);
    j->removed = 0;
    j->active = true;
    irc_printf(state, "MODE %s +b\r\n", channel);
    log_message(L_INFO, state, "[UNBAN] Walking ban list of %s for %s\n",
                channel, hostmask);
    return true;
  }
  log_message(L_INFO, state, "[UNBAN] No free job slot for %s\n", channel);
  return false;
}

/* One 367 entry.  Only masks that actually match the requester come off, and
 * never more than UNBAN_MAX_REMOVALS of them: a channel whose ban list is
 * mostly wildcards must not be emptied on one bot's say-so. */
void chan_unban_note_ban(bot_state_t *state, const char *channel,
                         const char *ban_mask) {
  unban_job_t *j = unban_job_find(state, channel);
  if (!j || !ban_mask || ban_mask[0] == '\0')
    return;
  if (j->removed >= UNBAN_MAX_REMOVALS)
    return;
  if (!auth_wildcard_match(ban_mask, j->hostmask))
    return;

  chan_t *c = channel_find(state, channel);
  if (!c || c->status != C_IN || !c->i_am_opped)
    return;

  irc_printf(state, "MODE %s -b %s\r\n", channel, ban_mask);
  j->removed++;
  log_message(L_INFO, state, "[UNBAN] Removed %s from %s (matched %s)\n",
              ban_mask, channel, j->hostmask);
}

void chan_unban_finish(bot_state_t *state, const char *channel) {
  unban_job_t *j = unban_job_find(state, channel);
  if (!j)
    return;
  if (j->removed == 0)
    log_message(L_INFO, state, "[UNBAN] No ban in %s matched %s\n", channel,
                j->hostmask);
  j->active = false;
}

void chan_access_service(bot_state_t *state, const char *request_id,
                         chan_req_kind_t kind, const char *channel,
                         const char *req_uuid, const char *nick,
                         const char *hostmask, const char *reply_to) {
  (void)req_uuid;
  if (!channel || channel[0] == '\0' || kind >= CHAN_REQ_KIND_COUNT)
    return;

  chan_t *c = channel_find(state, channel);
  if (!c || c->status != C_IN) {
    log_message(L_DEBUG, state,
                "[DEBUG] [CHANREQ] %s for %s ignored: not in channel\n",
                chan_req_kind_token(kind), channel);
    return;
  }

  switch (kind) {
  case CHAN_REQ_UNBAN:
    if (!hostmask || hostmask[0] == '\0')
      return;
    if (!c->i_am_opped) {
      log_message(L_DEBUG, state,
                  "[DEBUG] [UNBAN] Not opped in %s; cannot help\n", channel);
      return;
    }
    unban_job_start(state, channel, hostmask);
    break;

  case CHAN_REQ_INVITE:
    if (!nick || nick[0] == '\0')
      return;
    if (!c->i_am_opped) {
      log_message(L_DEBUG, state,
                  "[DEBUG] [INVITE] Not opped in %s; cannot help\n", channel);
      return;
    }
    log_message(L_INFO, state, "[INVITE] Inviting %s into %s (mesh request)\n",
                nick, channel);
    irc_printf(state, "INVITE %s %s\r\n", nick, channel);
    break;

  case CHAN_REQ_KEY:
    /* Being in the channel is enough -- ops are not needed to know the key,
     * and only a bot actually sitting in it has the current one. */
    if (c->key[0] == '\0') {
      log_message(L_DEBUG, state,
                  "[DEBUG] [CHANREQ] No key held for %s; staying quiet\n",
                  channel);
      return;
    }
    if (reply_to && reply_to[0] != '\0') {
      bot_comms_send_command(state, reply_to, "KEYIS %s %s", channel, c->key);
      log_message(L_INFO, state, "[CHANREQ] Sent key for %s to %s (~B2)\n",
                  channel, reply_to);
    } else if (request_id && request_id[0] != '\0') {
      hub_client_send_chan_reply(state, request_id, chan_req_kind_token(kind),
                                 channel, "ok", c->key);
      log_message(L_INFO, state, "[CHANREQ] Sent key for %s via hub\n",
                  channel);
    }
    break;

  default:
    break;
  }
}

/* A key handed to us by another bot.  Accepted only for a managed channel we
 * are actually locked out of, so a stray reply cannot rewrite a good key. */
void chan_access_accept_key(bot_state_t *state, const char *channel,
                            const char *key) {
  if (!channel || !key || key[0] == '\0')
    return;
  if (strlen(key) >= MAX_KEY) {
    log_message(L_INFO, state, "[CHANREQ] Oversized key for %s ignored\n",
                channel);
    return;
  }
  chan_t *c = channel_find(state, channel);
  if (!c || !c->is_managed)
    return;
  if (c->status == C_IN)
    return; /* already in: our own key is the authoritative one */
  /* Only for a channel we actually asked about, and only while that request
   * is still live -- an unsolicited key must not rewrite a working one. */
  if (c->last_access_request[CHAN_REQ_KEY] == 0 ||
      time(NULL) - c->last_access_request[CHAN_REQ_KEY] > CHAN_REPLY_ACCEPT_WINDOW) {
    log_message(L_INFO, state,
                "[CHANREQ] Unsolicited key for %s ignored\n", channel);
    return;
  }
  if (strcmp(c->key, key) == 0)
    return;
  /* learned, never existence (K|): the c| stamp stays, so a delete this
   * races is not undone */
  if (!chan_learn(c, key, (int)c->modes | M_K)) {
    log_message(L_INFO, state, "[CHANREQ] Malformed key for %s ignored\n", channel);
    return;
  }
  log_message(L_INFO, state, "[CHANREQ] Learned key for %s; retrying join\n",
              channel);
  hub_client_push_channel(state, c);
  config_write_with_state_pass(state);

  /* Go straight back in rather than waiting out JOIN_RETRY_TIME. */
  c->last_join_attempt = 0;
}

/* ---- K|: learned channel state ------------------------------------------ */
void chan_key_refresh(chan_t *c) {
  /* a shorter key must not leave the old key's tail behind the NUL (CH-4) */
  secure_wipe(c->key, sizeof(c->key));
  const char *k = c->l_ts > c->timestamp ? c->lkey : c->ckey;
  /* a stored ":foo" is the key `foo` on the server (the ':' is the parameter marker) */
  usnprintf(c->key, sizeof(c->key), "%s", k[0] == ':' ? k + 1 : k);
}

/* the one key check (CG-2); "" = the key was taken off */
static bool learned_key_ok(const char *k) { return chan_key_valid(k); }

bool chan_learn(chan_t *c, const char *key, int modes) {
  if (!key || !learned_key_ok(key)) return false;
  modes &= (M_K | M_I);
  if (c->l_ts > 0 && strcmp(c->key, key) == 0 && (int)c->modes == modes) return false;
  /* past the c| stamp as well: what was just seen is the key in use */
  time_t ts = lww_next_ts(c->l_ts > c->timestamp ? c->l_ts : c->timestamp);
  /* 2026-12-23: after this bot's clock was set back its own older stamps run
   * ahead of the clock, and "past them" would be a stamp the hubs refuse
   * (LWW_MAX_FUTURE).  Never stamp past 5 s short of what a hub accepts: an own
   * record up to there is still beaten, a stamp from the old fast clock is not
   * chased. */
  time_t cap = time(NULL) + LWW_MAX_FUTURE - 5;
  c->l_ts = ts > cap ? cap : ts;
  usnprintf(c->lkey, sizeof(c->lkey), "%s", key);
  c->modes = (chan_mode_t)modes;
  chan_key_refresh(c);
  return true;
}

void chan_learned_forget(chan_t *c) {
  secure_wipe(c->lkey, sizeof(c->lkey));
  c->l_ts = 0;
  c->modes = M_NONE;
  chan_key_refresh(c);
}

bool chan_learned_ingest(bot_state_t *state, const char *body) {
  char buf[CHAN_K_LINE_MAX];
  if (!body || strlen(body) >= sizeof(buf)) return false;
  usnprintf(buf, sizeof(buf), "%s", body);
  bool ok = false;
  char *f[4], *p = buf, *end = NULL;
  for (int n = 0; n < 4; n++) {
    f[n] = p;
    char *bar = strchr(p, '|');
    if (n < 3) {
      if (!bar) goto out;
      *bar = '\0';
      p = bar + 1;
    } else if (bar) {
      goto out;
    }
  }
  field_unescape_inplace(f[0]);
  long modes = strtol(f[2], &end, 10);
  if (end == f[2] || *end || modes < 0 || (modes & ~(long)(M_K | M_I))) goto out;
  long long ts = strtoll(f[3], &end, 10);
  if (end == f[3] || *end || ts <= 0 || !learned_key_ok(f[1])) goto out;
  chan_t *c = channel_find(state, f[0]);
  /* never existence: only for a channel managed here */
  if (!c || !c->is_managed || (time_t)ts < c->l_ts) goto out;
  if ((time_t)ts == c->l_ts) {
    char in[MAX_KEY + 16], cur[MAX_KEY + 16];
    usnprintf(in, sizeof(in), "%s|%ld", f[1], modes);
    usnprintf(cur, sizeof(cur), "%s|%d", c->lkey, (int)c->modes);
    bool newer = strcmp(in, cur) > 0;
    secure_wipe(in, sizeof(in));
    secure_wipe(cur, sizeof(cur));
    if (!newer) goto out;
  }
  usnprintf(c->lkey, sizeof(c->lkey), "%s", f[1]);
  c->modes = (chan_mode_t)modes;
  c->l_ts = (time_t)ts;
  chan_key_refresh(c);
  ok = true;
out:
  secure_wipe(buf, sizeof(buf));
  return ok;
}

int chan_format_l(const chan_t *c, char *buf, size_t cap) {
  int w = usnprintf(buf, cap, "K|%s|%s|%d|%ld\n", field_esc_tmp(c->name), c->lkey, (int)c->modes,
                   (long)c->l_ts);
  return (w < 0 || (size_t)w >= cap) ? -1 : w;
}

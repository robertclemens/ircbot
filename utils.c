#include <arpa/inet.h>
#include <ctype.h>
#ifdef HAVE_CURL
#include <curl/curl.h>
#endif
#include <dirent.h> /* cron_work_rm: used with or without curl */
#include <netdb.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/sha.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <errno.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/utsname.h>
#include "elf_needs.h"
#include "ca_certs.h"
#include "utf8_cut.h"
#include <sys/wait.h>
#include <signal.h>
#include <time.h>
#include <fcntl.h>
#include <unistd.h>

#include "bot.h"

void bot_set_startup_pass(bot_state_t *s, const char *pass) {
  /* Store plaintext and lock the page into RAM so it cannot be swapped.
   * See the threat-model comment on bot_state_t.startup_password in bot.h. */
  size_t n = pass ? strlen(pass) : 0;
  if (n >= MAX_PASS) n = MAX_PASS - 1;
  memcpy(s->startup_password, pass ? pass : "", n);
  memset(s->startup_password + n, 0, MAX_PASS - n);
  if (mlock(s->startup_password, MAX_PASS) != 0) {
    static bool warned = false;
    if (!warned) {
      warned = true;
      fprintf(stderr, "[WARN] mlock of the startup password page failed (%s): "
                      "it may be swapped out.\n", strerror(errno));
    }
  }
}

/* Config writes read the kept copy in place (bot_set_startup_pass leaves it
 * NUL-terminated): no second plaintext copy on the stack per write. */
bool config_write_with_state_pass(bot_state_t *s) {
  bool ok = config_write(s, s->startup_password);
  if (!ok && !s->retired) s->config_dirty = true;
  return ok;
}

/* A failed save keeps the change dirty: the main loop retries (BA-2). */
bool config_write_local_with_state_pass(bot_state_t *s) {
  bool ok = config_write_local(s, s->startup_password);
  if (!ok && !s->retired) s->config_dirty = true;
  return ok;
}

/* errno describes the cause only for a failed syscall/allocation; a caller
 * whose cause is not one clears errno first so no stale ": Success"/old text
 * is printed (review 2026-12-13 UT-15). */
_Noreturn void handle_fatal_error(const char *message) {
  if (errno) perror(message);
  else fprintf(stderr, "%s\n", message);
  exit(EXIT_FAILURE);
}


/* ---- Host capability probe (used by the hub-driven upgrade path) --------
 * Both answers describe the RUNNING binary, not the machine's capabilities in
 * the abstract: a bot reports what it can be replaced with.  The arch comes
 * from uname(2) so it matches the manifest's `uname -m` spelling; the libc is
 * decided at compile time because the binary is already linked against one and
 * musl publishes no runtime identifier. */
void updater_host_arch(char *out, size_t out_size) {
  if (!out || out_size == 0) return;
  struct utsname u;
  if (uname(&u) == 0 && u.machine[0]) {
    size_t n = strnlen(u.machine, out_size - 1);
    memcpy(out, u.machine, n);
    out[n] = '\0';
  } else {
    usnprintf(out, out_size, "unknown");
  }
}

/* The host's C library, at run time (2.5.4, irchub
 * docs/plans/2026-11-20_artifact_choice_plan.md §3): on Linux "gnu" when a
 * glibc program loader is present — whatever libc this build itself uses, so
 * a static (musl) build on Ubuntu can still take a gnu artifact — else
 * "musl"; elsewhere the OS name in lower case (freebsd, netbsd, openbsd,
 * darwin), which no Linux row ever matches.  As irchub hub_update_host_libc. */
void updater_host_libc(char *out, size_t out_size) {
  if (!out || out_size == 0) return;
#if defined(__linux__)
  static const char *const loaders[] = {"/lib64/ld-linux-x86-64.so.2", "/lib/ld-linux-x86-64.so.2",
                                        "/lib/ld-linux-aarch64.so.1", "/lib/ld-linux-armhf.so.3",
                                        "/lib/ld-linux.so.2"};
  for (size_t i = 0; i < sizeof(loaders) / sizeof(loaders[0]); i++)
    if (access(loaders[i], F_OK) == 0) {
      usnprintf(out, out_size, "gnu");
      return;
    }
  usnprintf(out, out_size, "musl");
#else
  struct utsname u;
  size_t w = 0;
  if (uname(&u) == 0)
    for (const char *c = u.sysname; *c && w + 1 < out_size; c++)
      if (isalnum((unsigned char)*c)) out[w++] = (char)tolower((unsigned char)*c);
  out[w] = '\0';
  if (!w) usnprintf(out, out_size, "unknown");
#endif
}

#ifdef HAVE_CURL /* only the curl-based updater asks */
/* The host's glibc version (the highest GLIBC_x.y its libc.so.6 defines,
 * read from that file's version table — elf_needs.c), or NULL when there is
 * none; asked once.  The same in a static and a glibc build, and in the Rust
 * trees.  A pre-filter only: the new build's -selftest decides. */
static const char *host_glibc(void) {
  static bool asked;
  static char ver[32];
  if (!asked) {
    asked = true;
    if (!en_glibc(ver, sizeof(ver))) ver[0] = '\0';
  }
  return ver[0] ? ver : NULL;
}
#endif

/* The variant this binary was built from.  The Rust twin answers "rs"; both
 * are wire- and config-compatible, so a node may be flipped either way. */
const char *updater_host_variant(void) { return "c"; }

static int local_strverscmp(const char *s1, const char *s2) {
  const unsigned char *p1 = (const unsigned char *)s1;
  const unsigned char *p2 = (const unsigned char *)s2;
  int state;
  unsigned char c1, c2;

  while ((c1 = *p1++) == (c2 = *p2++)) {
    if (c1 == '\0') return 0;
  }
  p1--;
  p2--;

  if (isdigit(c1) && isdigit(c2)) {
    state = 0;
    while (1) {
      if (state == 0) {
        if (c1 > c2)
          state = 1;
        else if (c1 < c2)
          state = -1;
      }
      if (!isdigit(*p1))
        c1 = 0;
      else
        c1 = *p1++;
      if (!isdigit(*p2))
        c2 = 0;
      else
        c2 = *p2++;
      if (!c1 && !c2) break;
      if (c1 == 0 && c2 != 0) return -1;
      if (c1 != 0 && c2 == 0) return 1;
    }
    return state;
  }
  return (int)p1[0] - (int)p2[0];
}

/* Release manifests spell versions with a leading 'v' ("v2.3.0") while
 * BOT_VERSION does not ("2.3.0"), and an admin may type either.  Compare them
 * on the numeric part alone: local_strverscmp("v0.0.1", "2.3.0") would
 * otherwise compare 'v' against '2' and report a downgrade as an upgrade,
 * which is exactly what the downgrade guard exists to stop. */
static const char *version_strip_v(const char *v) {
  if (!v) return "";
  return (*v == 'v' || *v == 'V') ? v + 1 : v;
}

/* Exported: the hub-upgrade handlers in hub_client.c compare the target
 * and min_from versions the hub sends against BOT_VERSION. */
int updater_version_cmp(const char *a, const char *b) {
  return local_strverscmp(version_strip_v(a), version_strip_v(b));
}

#ifdef HAVE_CURL /* only the curl-based updater compares for equality */
static bool version_eq(const char *a, const char *b) {
  return strcasecmp(version_strip_v(a), version_strip_v(b)) == 0;
}
#endif

/* ---- Upgrade hand-off marker -------------------------------------------
 * exec() throws away everything the old process knew, so the upgrade id and
 * the version we were aiming at are left in a file for the new binary to
 * find.  It is read exactly once, on the first authenticated hub link after
 * the restart, and removed there — see hub_client_report_upgrade_result(). */
bool upgrade_marker_write(const char *upgrade_id, const char *target_ver,
                          const char *variant, const char *ops) {
  if (!upgrade_id || !target_ver || !variant || !ops) return false;
  int fd = open(UPGRADE_MARKER_FILE, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC,
                0600);
  if (fd < 0) return false;
  (void)fchmod(fd, 0600); /* an old file keeps its mode otherwise (UT-5) */
  char line[256 + UPGRADE_OPS_MAX];
  /* Line 1: id|version|variant.  The variant is what makes a C<->Rust switch
   * at the same version checkable: without it the old build, restored by the
   * script's watchdog, would read the marker and report "ok".
   * Line 2: "ops #a #b" — the channels this bot is opped in now; the new
   * build reports done only once it is re-opped in each.  Older builds read
   * line 1 only. */
  int n = usnprintf(line, sizeof(line), "%s|%s|%s\nops%s%s\n", upgrade_id,
                   target_ver, variant, ops[0] ? " " : "", ops);
  bool ok = (n > 0 && n < (int)sizeof(line) && write(fd, line, (size_t)n) == n);
  /* On disk before the exec: a crash after COMMIT must not leave it empty
   * (RUP-B7; the directory is synced once, at the end of failback_stage). */
  if (ok && fsync(fd) != 0) ok = false;
  if (close(fd) != 0) ok = false;
  if (!ok) remove(UPGRADE_MARKER_FILE);
  return ok;
}

/* Read and consume the marker.  Returns false when no upgrade is pending,
 * which is the normal case for every ordinary start. */
bool updater_take_pending_upgrade(char *id_out, size_t id_size, char *ver_out,
                                  size_t ver_size, char *variant_out,
                                  size_t variant_size, char *ops_out,
                                  size_t ops_size) {
  if (!id_out || !ver_out || !variant_out || !ops_out || id_size == 0 ||
      ver_size == 0 || variant_size == 0 || ops_size == 0)
    return false;
  id_out[0] = ver_out[0] = variant_out[0] = ops_out[0] = '\0';

  FILE *f = fopen(UPGRADE_MARKER_FILE, "r");
  if (!f) return false;
  char line[256] = "";
  char ops_line[UPGRADE_OPS_MAX + 8] = "";
  bool got = (fgets(line, sizeof(line), f) != NULL);
  if (got && fgets(ops_line, sizeof(ops_line), f) &&
      strncmp(ops_line, "ops", 3) == 0 &&
      (ops_line[3] == ' ' || ops_line[3] == '\r' || ops_line[3] == '\n' ||
       ops_line[3] == '\0')) {
    /* "ops" alone (nothing opped) or "ops #a #b"; the Rust twin writes the
     * same, so a C<->Rust switch reads either. */
    ops_line[strcspn(ops_line, "\r\n")] = '\0';
    const char *p = ops_line + 3;
    while (*p == ' ') p++;
    size_t n = ops_size ? strnlen(p, ops_size - 1) : 0; /* cut to the caller's room */
    if (ops_size) {
      memcpy(ops_out, p, n);
      ops_out[n] = '\0';
    }
  }
  fclose(f);
  /* Consumed whatever it said: a marker we cannot parse must not be retried
   * on every reconnect for the rest of this process's life. */
  remove(UPGRADE_MARKER_FILE);
  if (!got) return false;

  char id[64] = "", ver[64] = "", variant[16] = "";
  if (usscanf(line, "%63[^|\r\n]|%63[^|\r\n]|%15[^|\r\n]", id, ver,
             variant) < 2)
    return false;
  if (!id[0] || !ver[0]) return false;
  usnprintf(id_out, id_size, "%s", id);
  usnprintf(ver_out, ver_size, "%s", ver);
  usnprintf(variant_out, variant_size, "%s", variant);
  return true;
}

/* ---- Failback ----------------------------------------------------------
 * A node must recover by itself: its admin may have no shell on the host.  One
 * script decides, called from two places: the upgrade script's background loop
 * every 10 s, and a temporary crontab line every minute, which outlives a reboot
 * or a killed loop.  It holds no secrets, and removes itself and the line once
 * the new build confirms or the old one is back.  The body is the same text in
 * all four trees: ircbot, ircbot.rs, irchub, irchub.rs. */
#define FAILBACK_FILE ".upgrade.failback"
#define FAILBACK_STATE ".upgrade.state"
#define FAILBACK_CONFIRM ".upgrade.confirmed"
#define CRON_HELPER ".cron.helper"

static const char *const FAILBACK_BODY[] = {
  "umask 077\n",
  "PATH=\"${PATH:-}:/usr/bin:/bin\"; export PATH\n",
  "cd \"$D\" 2>/dev/null || exit 1\n",
  "STATE=.upgrade.state; CONF=.upgrade.confirmed; SELF=${SELF:-.upgrade.failback}\n",
  "FAILF=.upgrade.failback\n",
  "LOCK=.upgrade.lock; TRIES=.upgrade.tries; PREV=\"$EXE.prev\"\n",
  "FAILTAG=\"# $PRODUCT:failback:$D:\"; PRODTAG=\"# $PRODUCT:production:$D:\"\n",
  "# A hardened daemon is not dumpable, so its /proc/<pid>/exe cannot be read: the\n",
  "# pid file and the process name say whether it is ours.\n",
  "COMM=$(basename \"$EXE\" | cut -c1-15)\n",
  "HLOCK=\"${HOME:-$D}/.irc-cron.lock\"\n",
  "HELD=\"\"\n",
  "\n",
  "take_lock() {\n",
  "  i=0; e=0\n",
  "  while :; do\n",
  "    if ( set -C; echo $$ >\"$1\" ) 2>/dev/null; then HELD=\"$HELD $1\"; return 0; fi\n",
  "    h=$(cat \"$1\" 2>/dev/null)\n",
  "    # Empty: its holder may be between create and write; look once more first.\n",
  "    if [ -z \"$h\" ] && [ \"$e\" = 0 ]; then e=1; sleep 1; continue; fi\n",
  "    e=0\n",
  "    if [ -n \"$h\" ] && kill -0 \"$h\" 2>/dev/null; then\n",
  "      i=$((i + 1)); [ \"$i\" -ge \"$2\" ] && return 1\n",
  "      sleep 1\n",
  "    elif { rm -f \"$1.tk$$\"; ( set -C; echo $$ >\"$1.tk$$\" ) 2>/dev/null; } &&\n",
  "         [ -s \"$1.tk$$\" ] && ln \"$1.tk$$\" \"$1.take\" 2>/dev/null; then\n",
  "      # $1.take is only ever linked in with its pid already written, so it is\n",
  "      # never empty (a full disk fails the write, and no name appears).  Only its\n",
  "      # holder clears a stale $1, and only while it still names the dead holder it\n",
  "      # saw: two waiters can never both take over.\n",
  "      rm -f \"$1.tk$$\"\n",
  "      [ \"$(cat \"$1\" 2>/dev/null)\" = \"$h\" ] && rm -f \"$1\"\n",
  "      rm -f \"$1.take\"\n",
  "    else\n",
  "      rm -f \"$1.tk$$\"\n",
  "      t=$(cat \"$1.take\" 2>/dev/null)\n",
  "      # An empty .take can only be an older script's, left by a failed write: look\n",
  "      # once more, then remove it.\n",
  "      if [ -z \"$t\" ] && [ -e \"$1.take\" ]; then\n",
  "        sleep 1; t=$(cat \"$1.take\" 2>/dev/null)\n",
  "        [ -z \"$t\" ] && rm -f \"$1.take\"\n",
  "      elif [ -n \"$t\" ] && ! kill -0 \"$t\" 2>/dev/null; then rm -f \"$1.take\"; fi\n",
  "      i=$((i + 1)); [ \"$i\" -ge \"$2\" ] && return 1\n",
  "      sleep 1\n",
  "    fi\n",
  "  done\n",
  "}\n",
  "drop_locks() { for l in $HELD; do rm -f \"$l\"; done; HELD=\"\"; }\n",
  "trap drop_locks EXIT\n",
  "\n",
  "clean() { printf '%s' \"$1\" | tr -d '|\\r\\n' | cut -c1-160; }\n",
  "set_state() { # phase pid note\n",
  "  printf '%s|%s|%s|%s|%s\\n' \"$ID\" \"$1\" \"$(date +%s)\" \"$2\" \"$(clean \"$3\")\" >\"$STATE.tmp\" &&\n",
  "    mv -f \"$STATE.tmp\" \"$STATE\"\n",
  "}\n",
  "read_state() {\n",
  "  rid=\"\"; phase=\"\"; since=0; spid=\"\"; note=\"\"\n",
  "  [ -f \"$STATE\" ] || return 1\n",
  "  IFS='|' read -r rid phase since spid note <\"$STATE\" || return 1\n",
  "  [ \"$rid\" = \"$ID\" ]\n",
  "}\n",
  "pid_now() { [ -f \"$PIDF\" ] && tr -dc 0-9 <\"$PIDF\"; }\n",
  "alive() {\n",
  "  p=$(pid_now)\n",
  "  [ -n \"$p\" ] && kill -0 \"$p\" 2>/dev/null && [ \"$(cat \"/proc/$p/comm\" 2>/dev/null)\" = \"$COMM\" ]\n",
  "}\n",
  "start_exe() { \"$EXE\" </dev/null >/dev/null 2>&1 & }\n",
  "\n",
  "# Read, change, write, read back, compare.  Only an answer that says there is\n",
  "# no crontab counts as empty: any other read error writes nothing, so a bad read\n",
  "# can never wipe an admin's jobs.  Only a line holding this tag changes, along with\n",
  "# tagged lines whose directory is gone; every other line stays as it was.\n",
  "cron_read() { # file\n",
  "  if ! crontab -l >\"$1\" 2>\"$1.err\"; then\n",
  "    grep -Eqi 'no crontab|no such file|does not exist' \"$1.err\" || return 1\n",
  "    : >\"$1\"\n",
  "  fi\n",
  "}\n",
  "cron_sweep() { # in out\n",
  "  sed -nE 's/.*# (ircbot|irchub):(production|failback):(\\/[^:]*):$/\\3/p' \"$1\" |\n",
  "    while IFS= read -r dd; do [ -d \"$dd\" ] || printf ':%s:\\n' \"$dd\"; done >\"$2.dead\" || return 1\n",
  "  if [ -s \"$2.dead\" ]; then\n",
  "    grep -vF -f \"$2.dead\" \"$1\" >\"$2\"\n",
  "    gst=$?\n",
  "    [ \"$gst\" -le 1 ] || return \"$gst\"\n",
  "  else\n",
  "    cp \"$1\" \"$2\" || return 1\n",
  "  fi\n",
  "}\n",
  "cron_edit() { # add|remove|orphan tag line\n",
  "  command -v crontab >/dev/null 2>&1 || return 3\n",
  "  take_lock \"$HLOCK\" 15 || return 5  # busy: the binary runs it again soon\n",
  "  T=\".upgrade.cron.$$\"; rc=1; n=0\n",
  "  # orphan: remove, but only while no upgrade script is here.  Looked at under\n",
  "  # the lock, so an upgrade that is starting keeps its line.\n",
  "  if [ \"$1\" = orphan ]; then\n",
  "    [ -e \"$FAILF\" ] && n=3 && rc=0\n",
  "    set -- remove \"$2\"\n",
  "  fi\n",
  "  while [ \"$n\" -lt 3 ]; do\n",
  "    n=$((n + 1))\n",
  "    cron_read \"$T.cur\" || break\n",
  "    if [ \"$1\" = remove ]; then\n",
  "      grep -qF \"$2\" \"$T.cur\"\n",
  "      gst=$?\n",
  "      [ \"$gst\" -eq 1 ] && { rc=0; break; }\n",
  "      [ \"$gst\" -eq 0 ] || { sleep 1; continue; }\n",
  "    fi\n",
  "    if [ \"$1\" = add ] && grep -qxF \"$3\" \"$T.cur\"; then rc=0; break; fi\n",
  "    cron_sweep \"$T.cur\" \"$T.swept\" || { sleep 1; continue; }\n",
  "    grep -vF \"$2\" \"$T.swept\" >\"$T.rest\"\n",
  "    gst=$?\n",
  "    [ \"$gst\" -le 1 ] || { sleep 1; continue; }\n",
  "    cp \"$T.rest\" \"$T.new\" || { sleep 1; continue; }\n",
  "    if [ \"$1\" = add ]; then\n",
  "      printf '%s\\n' \"$3\" >>\"$T.new\" || { sleep 1; continue; }\n",
  "    fi\n",
  "    crontab \"$T.new\" >/dev/null 2>&1 || { sleep 1; continue; }\n",
  "    crontab -l >\"$T.chk\" 2>/dev/null || { sleep 1; continue; }\n",
  "    grep -vF \"$2\" \"$T.chk\" >\"$T.filt\"\n",
  "    gst=$?\n",
  "    [ \"$gst\" -le 1 ] || { sleep 1; continue; }\n",
  "    grep -v '^# \\(DO NOT EDIT\\|(\\)' \"$T.filt\" >\"$T.a\"\n",
  "    gst=$?\n",
  "    [ \"$gst\" -le 1 ] || { sleep 1; continue; }\n",
  "    grep -v '^# \\(DO NOT EDIT\\|(\\)' \"$T.rest\" >\"$T.b\"\n",
  "    gst=$?\n",
  "    [ \"$gst\" -le 1 ] || { sleep 1; continue; }\n",
  "    if cmp -s \"$T.a\" \"$T.b\"; then\n",
  "      if [ \"$1\" = add ]; then grep -qF \"$2\" \"$T.chk\" && { rc=0; break; }\n",
  "      else grep -qF \"$2\" \"$T.chk\" || { rc=0; break; }; fi\n",
  "    fi\n",
  "    sleep 1\n",
  "  done\n",
  "  rm -f \"$T\".*\n",
  "  rm -f \"$HLOCK\"; HELD=$(printf '%s' \"$HELD\" | sed \"s| $HLOCK||\")\n",
  "  return \"$rc\"\n",
  "}\n",
  "# An upgrade's line whose script is gone: a \"done\" that found the crontab lock\n",
  "# busy left it behind.  A helper that finds the lock busy here exits 5 (busy),\n",
  "# and the binary runs it again in 10-30 s.\n",
  "orphan_or_busy() {\n",
  "  [ -e \"$FAILF\" ] && return 0\n",
  "  command -v crontab >/dev/null 2>&1 || return 0\n",
  "  T=\".upgrade.cron.$$\"\n",
  "  cron_read \"$T.fo\" || { rm -f \"$T\".*; return 0; }\n",
  "  grep -qF \"$FAILTAG\" \"$T.fo\"; f=$?\n",
  "  rm -f \"$T\".*\n",
  "  [ \"$f\" = 0 ] || return 0\n",
  "  cron_edit orphan \"$FAILTAG\"\n",
  "  [ $? = 5 ] && { rm -f \"$SELF\"; exit 5; }\n",
  "  return 0\n",
  "}\n",
  "fail_line() {\n",
  "  printf \"* * * * * [ -x '%s/%s' ] && '%s/%s' tick >/dev/null 2>&1 %s\\n\" \\\n",
  "    \"$D\" \"$SELF\" \"$D\" \"$SELF\" \"$FAILTAG\"\n",
  "}\n",
  "prod_line() {\n",
  "  printf \"*/5 * * * * [ -x '%s' ] && IRC_CRON=1 '%s' >/dev/null 2>&1 %s\\n\" \\\n",
  "    \"$EXE\" \"$EXE\" \"$PRODTAG\"\n",
  "}\n",
  "# What this instance's production line is: 0 ours, 10 a hand-written line runs\n",
  "# this binary, 11 none, 3 no crontab tool, 1 it cannot be read.\n",
  "cron_status() {\n",
  "  command -v crontab >/dev/null 2>&1 || return 3\n",
  "  T=\".upgrade.cron.$$\"\n",
  "  cron_read \"$T.st\" || { rm -f \"$T\".*; return 1; }\n",
  "  rc=11\n",
  "  if grep -qF \"$PRODTAG\" \"$T.st\"; then rc=0\n",
  "  elif grep -vE '^[[:space:]]*#' \"$T.st\" | grep -qF \"$EXE\"; then rc=10\n",
  "  fi\n",
  "  rm -f \"$T\".*\n",
  "  return \"$rc\"\n",
  "}\n",
  "safe_path() { case \"$D\" in *[!A-Za-z0-9._/-]*) return 1 ;; esac; }\n",
  "# 2.5.6: a tagged line in an older form (it touched .cron.seen) is rewritten;\n",
  "# the copy cron starts now stamps the pid file instead (IRC_CRON=1).\n",
  "cron_fresh() {\n",
  "  safe_path || return 0\n",
  "  T=\".upgrade.cron.$$\"\n",
  "  if cron_read \"$T.ln\" && ! grep -qxF \"$(prod_line)\" \"$T.ln\"; then\n",
  "    rm -f \"$T\".*\n",
  "    [ -f \"$PIDF\" ] && touch \"$PIDF\"\n",
  "    rm -f .cron.seen\n",
  "    cron_edit add \"$PRODTAG\" \"$(prod_line)\"\n",
  "  fi\n",
  "  rm -f \"$T\".*\n",
  "}\n",
  "\n",
  "# keep = leave the state file, for the build that has to report it\n",
  "finish() {\n",
  "  cron_edit remove \"$FAILTAG\"\n",
  "  [ \"${1:-}\" = keep ] || rm -f \"$STATE\"\n",
  "  rm -f \"$CONF\" \"$TRIES\" \"$SELF\" \"./$SCRIPT\"\n",
  "  drop_locks\n",
  "  exit 1\n",
  "}\n",
  "\n",
  "# CL-25: a saved pid is the installer's only while its command line says so.\n",
  "ours() { # pid\n",
  "  [ -n \"$SCRIPT\" ] && [ -r \"/proc/$1/cmdline\" ] || return 1\n",
  "  case \"$(tr '\\0' ' ' <\"/proc/$1/cmdline\" 2>/dev/null)\" in *\"$SCRIPT\"*) return 0 ;; esac\n",
  "  return 1\n",
  "}\n",
  "\n",
  "restore() { # reason\n",
  "  read_state\n",
  "  [ -n \"$spid\" ] && [ \"$spid\" != \"$PPID\" ] && [ \"$spid\" != \"$$\" ] && ours \"$spid\" && kill \"$spid\" 2>/dev/null\n",
  "  if alive; then\n",
  "    p=$(pid_now); kill \"$p\" 2>/dev/null\n",
  "    i=0\n",
  "    while kill -0 \"$p\" 2>/dev/null && [ \"$i\" -lt 5 ]; do sleep 1; i=$((i + 1)); done\n",
  "    kill -9 \"$p\" 2>/dev/null\n",
  "  fi\n",
  "  if [ ! -f \"$PREV\" ]; then\n",
  "    [ -x \"$EXE\" ] && ! alive && start_exe\n",
  "    set_state failback-gave-up \"\" \"$1; no previous build retained\"\n",
  "    return\n",
  "  fi\n",
  "  mv -f \"$EXE\" \"$EXE.failed\" 2>/dev/null\n",
  "  if ! mv -f \"$PREV\" \"$EXE\"; then\n",
  "    mv -f \"$EXE.failed\" \"$EXE\" 2>/dev/null\n",
  "    set_state failback-gave-up \"\" \"$1; could not restore the previous build\"\n",
  "    return\n",
  "  fi\n",
  "  cn=\"\"\n",
  "  if [ -s \"$CFG.prev\" ]; then\n",
  "    chmod 600 \"$CFG.prev\" && mv -f \"$CFG.prev\" \"$CFG\" || cn=\"; could not restore the previous config\"\n",
  "  fi\n",
  "  rm -f \"$PIDF\"\n",
  "  set_state restored \"\" \"$1$cn\"\n",
  "  start_exe\n",
  "}\n",
  "\n",
  "tick() {\n",
  "  # Another upgrade's state: it is about to replace this script, so leave it be.\n",
  "  read_state || { [ -n \"$rid\" ] && exit 1; finish; }\n",
  "  now=$(date +%s); age=$((now - since))\n",
  "  if [ \"$now\" -ge \"$HARD\" ]; then\n",
  "    case \"$phase\" in\n",
  "      restored|failback-gave-up) ;;\n",
  "      *) set_state failback-gave-up \"\" \"the upgrade never finished\" ;;\n",
  "    esac\n",
  "    finish keep\n",
  "  fi\n",
  "  case \"$phase\" in\n",
  "    installing)\n",
  "      if ! kill -0 \"$spid\" 2>/dev/null; then restore \"the install was interrupted\"\n",
  "      elif [ \"$age\" -ge \"$INSTALL_LIMIT\" ]; then restore \"the install took over $INSTALL_LIMIT s\"\n",
  "      fi ;;\n",
  "    started)\n",
  "      if [ -f \"$CONF\" ] && [ \"$(cat \"$CONF\" 2>/dev/null)\" = \"$ID\" ] && alive; then finish\n",
  "      elif ! alive; then\n",
  "        [ \"$age\" -ge \"$WATCH\" ] && restore \"the new build did not stay up\"\n",
  "      elif [ \"$age\" -ge \"$CONFIRM_LIMIT\" ]; then restore \"$NOTE within $CONFIRM_LIMIT s\"\n",
  "      fi ;;\n",
  "    restored)\n",
  "      alive && finish keep\n",
  "      t=$(cat \"$TRIES\" 2>/dev/null); t=$((${t:-0} + 1)); echo \"$t\" >\"$TRIES\"\n",
  "      if [ \"$t\" -ge 5 ]; then\n",
  "        set_state failback-gave-up \"\" \"$note; the previous build will not start\"\n",
  "        finish keep\n",
  "      fi\n",
  "      start_exe ;;\n",
  "    failback-gave-up) finish keep ;;\n",
  "    *) finish ;;\n",
  "  esac\n",
  "  return 0\n",
  "}\n",
  "\n",
  "# The cron-* arguments are a one-shot helper's: it runs once and removes itself.\n",
  "case \"${1:-tick}\" in\n",
  "  install)\n",
  "    safe_path || exit 3\n",
  "    cron_edit add \"$FAILTAG\" \"$(fail_line)\"; exit $? ;;\n",
  "  phase) take_lock \"$LOCK\" 20 && set_state \"$2\" \"$3\" \"\" ;;\n",
  "  restore) take_lock \"$LOCK\" 20 && restore \"$2\" ;;\n",
  "  done) take_lock \"$LOCK\" 20 || exit 5; finish ;;\n",
  "  # A loop names its upgrade: a loop that outlived it stops here, touching nothing.\n",
  "  tick) [ -n \"${2:-}\" ] && [ \"$2\" != \"$ID\" ] && exit 1\n",
  "    take_lock \"$LOCK\" 2 || exit 0; tick ;;\n",
  "  cron-status) orphan_or_busy; cron_status; rc=$?\n",
  "    [ \"$rc\" = 0 ] && { cron_fresh; cron_status; rc=$?; }\n",
  "    rm -f \"$SELF\"; exit \"$rc\" ;;\n",
  "  cron-on)\n",
  "    orphan_or_busy\n",
  "    cron_status; rc=$?\n",
  "    [ \"$rc\" = 0 ] && { cron_fresh; cron_status; rc=$?; }\n",
  "    if [ \"$rc\" = 11 ]; then\n",
  "      if safe_path; then\n",
  "        [ -f \"$PIDF\" ] && touch \"$PIDF\"  # the stamp starts now\n",
  "        cron_edit add \"$PRODTAG\" \"$(prod_line)\" && cron_status; rc=$?\n",
  "      else\n",
  "        rc=4\n",
  "      fi\n",
  "    fi\n",
  "    rm -f \"$SELF\"; exit \"$rc\" ;;\n",
  "  cron-off)\n",
  "    orphan_or_busy\n",
  "    rc=0\n",
  "    cron_edit remove \"$PRODTAG\" || rc=$?\n",
  "    if [ \"$rc\" = 0 ]; then cron_status; rc=$?; fi\n",
  "    rm -f \"$SELF\"; exit \"$rc\" ;;\n",
  "  cron-drop)\n",
  "    rc=0\n",
  "    cron_edit remove \"$PRODTAG\" || rc=$?\n",
  "    cron_edit remove \"$FAILTAG\" || rc=$?\n",
  "    if [ \"$rc\" = 0 ]; then\n",
  "      cron_status; [ $? = 10 ] && rc=10\n",
  "    fi\n",
  "    rm -f \"$SELF\"; exit \"$rc\" ;;\n",
  "esac\n",
  "exit 0\n"
};

/* A value for the script's header: single-quoted, so nothing in a path expands */
static void failback_quoted(FILE *f, const char *name, const char *value) {
  fprintf(f, "%s='", name);
  for (const char *p = value; *p; p++) {
    if (*p == '\'') fputs("'\\''", f);
    else fputc(*p, f);
  }
  fputs("'\n", f);
}

/* The script, for one upgrade (FAILBACK_FILE) or one crontab change (CRON_HELPER). */
static bool failback_write(const char *path, const char *exe, const char *id, bool is_bin,
                           const char *cfg, const char *pidf, const char *script,
                           const char *note, const char *self) {
  char dir[PATH_MAX];
  usnprintf(dir, sizeof(dir), "%s", exe);
  char *slash = strrchr(dir, '/');
  if (!slash) return false;
  *slash = '\0';
  int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0700);
  if (fd >= 0) (void)fchmod(fd, 0700);
  FILE *f = fd >= 0 ? fdopen(fd, "w") : NULL;
  if (!f) {
    if (fd >= 0) close(fd);
    return false;
  }
  int install = is_bin ? UPGRADE_INSTALL_SECS : UPGRADE_BUILD_SECS;
  fputs("#!/bin/sh\n", f);
  fputs("# Written by ircbot: removes itself.  See its README.\n", f);
  failback_quoted(f, "PRODUCT", "ircbot");
  failback_quoted(f, "SELF", self);
  failback_quoted(f, "D", dir);
  failback_quoted(f, "EXE", exe);
  failback_quoted(f, "ID", id);
  failback_quoted(f, "CFG", cfg);
  failback_quoted(f, "PIDF", pidf);
  failback_quoted(f, "SCRIPT", script);
  failback_quoted(f, "NOTE", note);
  fprintf(f, "INSTALL_LIMIT=%d\nCONFIRM_LIMIT=%d\nWATCH=%d\nHARD=%lld\n", install,
          UPGRADE_CONFIRM_SECS, UPGRADE_WATCH_SECS,
          (long long)time(NULL) + install + UPGRADE_CONFIRM_SECS + UPGRADE_FAILBACK_EXPIRY);
  for (size_t i = 0; i < sizeof(FAILBACK_BODY) / sizeof(FAILBACK_BODY[0]); i++)
    fputs(FAILBACK_BODY[i], f);
  (void)fchmod(fileno(f), 0700);
  /* On disk before it is renamed into place: cron runs it after a crash. */
  bool synced = fflush(f) == 0 && !ferror(f) && fsync(fileno(f)) == 0;
  if (fclose(f) != 0 || !synced) {
    remove(path);
    return false;
  }
  return true;
}

/* In a forked child: close every descriptor above stderr, up to the process
 * limit, so no IRC/hub/DCC socket or lock leaks into a long-lived helper
 * (review 2026-12-13 UT-7). */
static void close_from_3(void) {
  long maxfd = sysconf(_SC_OPEN_MAX);
  if (maxfd < 0 || maxfd > 65536) maxfd = 65536;
  for (int fd = 3; fd < maxfd; fd++) close(fd);
}

/* Run the script with one argument; its exit status, -1 if it could not run. */
static int failback_run(const char *arg) {
  pid_t pid = fork();
  if (pid < 0) return -1;
  if (pid == 0) {
    close_from_3();
    execl("./" FAILBACK_FILE, "./" FAILBACK_FILE, arg, (char *)NULL);
    _exit(127);
  }
  int st = 0;
  if (waitpid(pid, &st, 0) != pid || !WIFEXITED(st)) return -1;
  return WEXITSTATUS(st);
}

/* Takes the upgrade back out of cron and off the disk. */
/* False when the script stays busy twice (exit 5): a tick holds its lock inside finish()
 * and would delete what a new upgrade lays down (DL-27, as the Rust hub). */
static bool failback_clear_checked(void) {
  if (access(FAILBACK_FILE, X_OK) == 0) {
    int rc = failback_run("done");
    if (rc == 5) rc = failback_run("done");
    if (rc == 5) return false;
  }
  remove(FAILBACK_STATE);
  remove(FAILBACK_CONFIRM);
  return true;
}

static void failback_clear(void) {
  if (!failback_clear_checked()) {
    remove(FAILBACK_STATE);
    remove(FAILBACK_CONFIRM);
  }
}

/* CL-26: an in-process rollback must not take its own safety net away before the
 * old build is running.  The script is left in place with the state set to
 * "restored": its tick starts the old build if the exec below fails or the
 * build exits at once, and cleans up once it is alive.  No script, or a state
 * that cannot be rewritten: the plain clear, as before. */
static void failback_mark_restored(const char *why) {
  char line[256], tmp[64];
  FILE *f = access(FAILBACK_FILE, X_OK) == 0 ? fopen(FAILBACK_STATE, "r") : NULL;
  bool got = f && fgets(line, sizeof(line), f) != NULL;
  if (f) fclose(f);
  char *bar = got ? strchr(line, '|') : NULL;
  if (!bar || bar == line) {
    failback_clear();
    return;
  }
  if (strncmp(bar + 1, "restored|", 9) == 0 || strncmp(bar + 1, "failback-gave-up|", 17) == 0)
    return; /* the script is already on it */
  *bar = '\0';
  usnprintf(tmp, sizeof(tmp), "%s.tmp", FAILBACK_STATE);
  unlink(tmp);
  int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
  f = fd >= 0 ? fdopen(fd, "w") : NULL;
  if (!f) {
    if (fd >= 0) close(fd);
  } else {
    char note[161];
    size_t n = 0;
    for (const char *q = why ? why : ""; *q && n < sizeof(note) - 1; q++)
      if (*q != '|' && *q != '\r' && *q != '\n') note[n++] = *q;
    note[n] = '\0';
    fprintf(f, "%s|restored|%lld||%s\n", line, (long long)time(NULL), note);
    if (fclose(f) == 0 && rename(tmp, FAILBACK_STATE) == 0) return;
  }
  unlink(tmp);
  failback_clear();
}

/* CL-24: set when the confirm could not be written; tried again until the
 * state moves on, or a good build is rolled back. */
static bool g_confirm_retry = false;

/* The new build is up and has proved it can do its job. */
void updater_failback_confirm(void) {
  char line[256];
  g_confirm_retry = false;
  FILE *f = fopen(FAILBACK_STATE, "r");
  if (!f) {
    if (errno != ENOENT) g_confirm_retry = true; /* a state we could not open is read again */
    return;
  }
  bool got = fgets(line, sizeof(line), f) != NULL;
  fclose(f);
  if (!got) return;
  char *phase = strchr(line, '|');
  if (!phase) return;
  *phase++ = '\0';
  if (strncmp(phase, "started|", 8) != 0) return;
  char tmp[64];
  usnprintf(tmp, sizeof(tmp), "%s.tmp", FAILBACK_CONFIRM);
  f = fopen(tmp, "w");
  if (!f) {
    g_confirm_retry = true;
    return;
  }
  fprintf(f, "%s\n", line);
  if (fclose(f) != 0 || rename(tmp, FAILBACK_CONFIRM) != 0) g_confirm_retry = true;
}

/* Why this build is running instead of the one asked for: the note the script
 * wrote when it restored it.  Taken once. */
bool updater_failback_note(char *out, size_t out_size) {
  char line[256];
  out[0] = '\0';
  FILE *f = fopen(FAILBACK_STATE, "r");
  if (!f) return false;
  bool got = fgets(line, sizeof(line), f) != NULL;
  fclose(f);
  if (!got) return false;
  line[strcspn(line, "\r\n")] = '\0';
  char *phase = strchr(line, '|');
  if (!phase) return false;
  phase++;
  if (strncmp(phase, "restored|", 9) != 0 &&
      strncmp(phase, "failback-gave-up|", 17) != 0)
    return false;
  char *note = strrchr(phase, '|');
  if (!note || !note[1]) return false;
  usnprintf(out, out_size, "%s", note + 1);
  remove(FAILBACK_STATE);
  return true;
}

/* A bot with no hub: there is no link to report on, so the first time it is on IRC
 * it settles its own upgrade.  Once per process. */
void updater_standalone_tick(bot_state_t *state) {
  static bool done = false;
  if (g_confirm_retry) updater_failback_confirm();
  if (done || state->hub_count != 0 || !(state->status & S_AUTHED)) return;
  done = true;
  char id[64], want[64], want_variant[16], ops[UPGRADE_OPS_MAX];
  if (!updater_take_pending_upgrade(id, sizeof(id), want, sizeof(want), want_variant,
                                    sizeof(want_variant), ops, sizeof(ops)))
    return;
  if (updater_version_cmp(BOT_VERSION, want) == 0) {
    updater_failback_confirm();
    log_message(L_INFO, state, "[UPGRADE] Now running %s\n", BOT_VERSION);
    return;
  }
  char note[192];
  if (!updater_failback_note(note, sizeof(note))) usnprintf(note, sizeof(note), "reason unknown");
  log_message(L_INFO, state, "[UPGRADE] The upgrade to %s did not hold, back on %s: %s\n", want,
              BOT_VERSION, note);
}

/* ---- Production crontab line --------------------------------------------
 * An instance's keepalive line, tagged "# <product>:production:<dir>:".  Off
 * unless a hub says otherwise, and only ever this one tagged line: everything
 * else in the crontab is read and left alone.  The script runs as a child, so a
 * slow crontab never holds up the event loop. */
static pid_t g_cron_pid = 0;
static time_t g_cron_started = 0, g_cron_next = 0, g_cron_stat = 0;
static time_t g_fetch_said = 0, g_build_said = 0; /* progress-note throttles */
static int g_cron_wanted = -1;  /* -1 no hub has said, 0 off, 1 on */
static char g_cron_status[CRON_STATUS_MAX + 1] = "";
static bool g_cron_ours = false;

static const char *cron_helper_run_arg(const char *exe, const char **fail) {
  *fail = NULL;
  if (g_cron_wanted == 1 && access(PASS_FILE, F_OK) != 0) {
    *fail = "no .ircbot.pass";
    return NULL;
  }
  if (!failback_write(CRON_HELPER, exe, "", true, CONFIG_FILE, PID_FILE, "upgrade.sh", "",
                      CRON_HELPER)) {
    *fail = "cannot write here";
    return NULL;
  }
  return g_cron_wanted == 1 ? "cron-on" : g_cron_wanted == 0 ? "cron-off" : "cron-status";
}

/* Reaped after the tick killed it for CRON_HELPER_TIMEOUT (UT-6). */
#define CRON_RC_TIMEOUT 124

static void cron_note(int rc, time_t now) {
  char next[sizeof(g_cron_status)];
  g_cron_ours = rc == 0;
  if (rc == 0) usnprintf(next, sizeof(next), "yes");
  else if (rc == 10) usnprintf(next, sizeof(next), "manual");
  else if (rc == 11 || (rc == 3 && g_cron_wanted != 1)) usnprintf(next, sizeof(next), "no");
  else if (rc == 3) usnprintf(next, sizeof(next), "failed:no crontab tool");
  else if (rc == 4) usnprintf(next, sizeof(next), "failed:unsafe path");
  else if (rc == CRON_RC_BUSY) usnprintf(next, sizeof(next), "busy");
  else if (rc == CRON_RC_TIMEOUT) usnprintf(next, sizeof(next), "failed:timed out");
  else usnprintf(next, sizeof(next), "failed:cannot read crontab");
  usnprintf(g_cron_status, sizeof(g_cron_status), "%s", next);
  /* Ours: look at the stamp in this same pass, so a host whose cron is dead
   * stays "silent" instead of reading "yes" for a minute after every check. */
  g_cron_stat = g_cron_ours ? 0 : now;
  /* Another node held the lock: soon, not in an hour, and never later than an
   * order that arrived meanwhile has already asked for. */
  if (rc == CRON_RC_BUSY) {
    time_t at = now + CRON_BUSY_RETRY_MIN +
                (time_t)(((unsigned long)getpid() * 2654435761UL + (unsigned long)now) %
                         CRON_BUSY_RETRY_SPAN);
    if (at < g_cron_next) g_cron_next = at;
  }
}

/* The helper's work files are .upgrade.cron.<its pid>.*: a helper that was
 * killed could not remove them, and they hold a copy of the crontab. */
static void cron_work_rm(pid_t pid) {
  char pre[48];
  int n = usnprintf(pre, sizeof(pre), ".upgrade.cron.%ld.", (long)pid);
  if (n <= 0 || n >= (int)sizeof(pre)) return;
  DIR *d = opendir(".");
  if (!d) return;
  struct dirent *e;
  while ((e = readdir(d)) != NULL)
    if (strncmp(e->d_name, pre, (size_t)n) == 0) (void)unlink(e->d_name);
  closedir(d);
}

/* Kill the helper and whatever it started (a hung crontab, a sleep): it leads
 * a process group of its own. */
static void cron_helper_kill(pid_t pid) {
  if (kill(-pid, SIGKILL) != 0) kill(pid, SIGKILL);
}

/* What updater_cron_tick last found: yes, silent, manual, no, busy or failed:<why>. */
const char *updater_cron_status(void) { return g_cron_status; }

/* A hub's order. */
void updater_cron_set(bool on) {
  int want = on ? 1 : 0;
  if (want != g_cron_wanted) g_cron_next = 0;
  g_cron_wanted = want;
}

/* True when the status changed, so the hub should hear it. */
bool updater_cron_tick(const char *exe) {
  time_t now = time(NULL);
  char before[sizeof(g_cron_status)];
  usnprintf(before, sizeof(before), "%s", g_cron_status);
  if (g_cron_pid > 0) {
    int st = 0;
    pid_t r = waitpid(g_cron_pid, &st, WNOHANG);
    if (r == 0) {
      if (now - g_cron_started > CRON_HELPER_TIMEOUT) cron_helper_kill(g_cron_pid);
      return false;
    }
    cron_work_rm(g_cron_pid);
    g_cron_pid = 0;
    remove(CRON_HELPER);
    cron_note(r > 0 && WIFEXITED(st) ? WEXITSTATUS(st)
                                     : (r > 0 && WIFSIGNALED(st)) ? CRON_RC_TIMEOUT : 1, now);
  }
  if (now >= g_cron_next && exe && exe[0]) {
    const char *fail = NULL;
    const char *arg = cron_helper_run_arg(exe, &fail);
    if (!arg) {
      usnprintf(g_cron_status, sizeof(g_cron_status), "failed:%s", fail);
      g_cron_ours = false; /* a failed check is not "ours": no later line may overwrite it */
      g_cron_next = now + CRON_CHECK_SECS;
    } else {
      pid_t pid = fork();
      if (pid == 0) {
        (void)setpgid(0, 0);
        close_from_3();
        execl("./" CRON_HELPER, "./" CRON_HELPER, arg, (char *)NULL);
        _exit(127);
      }
      if (pid > 0) {
        (void)setpgid(pid, pid);
        g_cron_pid = pid;
        g_cron_started = now;
      } else {
        remove(CRON_HELPER);
        usnprintf(g_cron_status, sizeof(g_cron_status), "failed:cannot start the helper");
        g_cron_ours = false; /* a failed check is not "ours": no later line may overwrite it */
      }
      /* Set before it finishes: an order that arrives meanwhile clears this, and
       * must not be overwritten when this child ends. */
      g_cron_next = now + CRON_CHECK_SECS;
    }
  }
  /* Each run of the line (IRC_CRON=1) stamps the pid file: the copy cron
   * starts finds it locked and sets its mtime before it exits, and a start
   * by cron writes it afresh.  No stamp for CRON_SILENT_SECS: no cron daemon. */
  if (g_cron_ours && now - g_cron_stat >= 60) {
    struct stat cs;
    g_cron_stat = now;
    bool quiet = stat(PID_FILE, &cs) != 0 || now - cs.st_mtime > CRON_SILENT_SECS;
    usnprintf(g_cron_status, sizeof(g_cron_status), "%s", quiet ? "silent" : "yes");
  }
  return strcmp(before, g_cron_status) != 0;
}

/* The node is being deleted: both tagged lines go.  0 gone, 10 gone but a
 * hand-written line still runs this binary, anything else could not. */
int updater_cron_drop(const char *exe) {
  if (g_cron_pid > 0) {
    cron_helper_kill(g_cron_pid);
    (void)waitpid(g_cron_pid, NULL, 0);
    cron_work_rm(g_cron_pid);
    g_cron_pid = 0;
  }
  if (!failback_write(CRON_HELPER, exe, "", true, CONFIG_FILE, PID_FILE, "upgrade.sh", "",
                      CRON_HELPER))
    return 1;
  pid_t pid = fork();
  if (pid < 0) return 1;
  if (pid == 0) {
    close_from_3();
    execl("./" CRON_HELPER, "./" CRON_HELPER, "cron-drop", (char *)NULL);
    _exit(127);
  }
  int st = 0;
  int rc = waitpid(pid, &st, 0) == pid && WIFEXITED(st) ? WEXITSTATUS(st) : 1;
  remove(CRON_HELPER);
  return rc;
}

/* A keepalive line can fire while an upgrade installs, when no daemon holds the
 * pid lock.  Starting the old build then would make the new one refuse to start,
 * so a start waits that out.  A stale file past its limits stops nothing. */
bool updater_install_in_progress(void) {
  char line[256];
  FILE *f = fopen(FAILBACK_STATE, "r");
  if (!f) return false;
  bool got = fgets(line, sizeof(line), f) != NULL;
  fclose(f);
  if (!got) return false;
  char *phase = strchr(line, '|');
  if (!phase || strncmp(phase + 1, "installing|", 11) != 0) return false;
  long long since = 0, pid = 0;
  if (usscanf(phase + 12, "%lld|%lld", &since, &pid) != 2 || pid <= 0) return false;
  if (time(NULL) - since > UPGRADE_BUILD_SECS + 60) return false;
  return kill((pid_t)pid, 0) == 0;
}


/* Put back the binary and config a hub-driven upgrade retained, then restart
 * onto them.  Used for CMD_UPGRADE_ABORT: by the time it arrives the new
 * build is already the running process, so undoing it means another exec. */
bool updater_hub_rollback(bot_state_t *state, const char *reason) {
  if (!state) return false;
  char prev_exe[PATH_MAX + 8], prev_cfg[PATH_MAX];
  if (usnprintf(prev_exe, sizeof(prev_exe), "%s%s", state->executable_path,
               UPGRADE_PREV_SUFFIX) >= (int)sizeof(prev_exe) ||
      usnprintf(prev_cfg, sizeof(prev_cfg), "%s%s", CONFIG_FILE,
               UPGRADE_PREV_SUFFIX) >= (int)sizeof(prev_cfg))
    return false;
  if (access(prev_exe, X_OK) != 0) {
    log_message(L_INFO, state,
                "[UPGRADE] Rollback requested (%s) but no retained binary\n",
                reason ? reason : "no reason given");
    return false;
  }

  log_message(L_INFO, state, "[UPGRADE] Rolling back to the retained build: %s\n",
              reason ? reason : "hub aborted the upgrade");
  /* Binary first: if its rename fails nothing was touched, so the running
   * build keeps its own config and the retained config copy (UT-3).  The
   * restart below is ours (execl), so nothing starts between the two renames. */
  if (rename(prev_exe, state->executable_path) != 0) {
    log_message(L_INFO, state, "[UPGRADE] Could not restore %s\n", prev_exe);
    return false;
  }
  if (access(prev_cfg, R_OK) == 0 && rename(prev_cfg, CONFIG_FILE) != 0)
    log_message(L_INFO, state,
                "[UPGRADE] Could not restore %s; keeping the current one\n",
                prev_cfg);
  remove(UPGRADE_MARKER_FILE);
  failback_mark_restored(reason ? reason : "hub aborted the upgrade");

  irc_printf(state, "QUIT :Upgrade aborted; restoring previous build...\r\n");
  irc_disconnect(state);
  dcc_close_all(state, "Bot rolling back; closing.");
  hub_client_disconnect(state);
  close(state->pid_fd);
  remove(PID_FILE);
  sleep(1);
  execl(state->executable_path, state->executable_path, (char *)NULL);
  handle_fatal_error("execl rollback");
}
#ifdef HAVE_CURL

/* curl 7.85 replaced the bitmask protocol options with string ones and marked
 * the old pair deprecated; Rocky 8's 7.61 has only the bitmask.  Pick at
 * compile time so both build warning-free.  HTTP/1.1 only: a static build
 * links Alpine's libcurl with HTTP/2 and HTTP/3 compiled in, and pinning the
 * version keeps that code (nghttp2/nghttp3) unreachable — the Rust updater's
 * ureq speaks HTTP/1.1 alone.  No Accept-Encoding is ever set, so brotli /
 * zstd / gzip decoding never runs either; IDN only runs for a non-ASCII host,
 * which validate_url never lets through. */
/* The file scheme is for the testnet's file:// release base only (review
 * 2026-12-13 UT-14); a production build speaks https alone. */
#ifdef IRC_TEST_HOOKS
#define UPD_PROTO_STR "https,file"
#define UPD_PROTO_MASK (CURLPROTO_HTTPS | CURLPROTO_FILE)
#else
#define UPD_PROTO_STR "https"
#define UPD_PROTO_MASK CURLPROTO_HTTPS
#endif
#if LIBCURL_VERSION_NUM >= 0x075500
#define UPDATER_SET_PROTOCOLS(h)                                               \
  do {                                                                         \
    curl_easy_setopt((h), CURLOPT_PROTOCOLS_STR, UPD_PROTO_STR);               \
    curl_easy_setopt((h), CURLOPT_REDIR_PROTOCOLS_STR, "https");               \
    curl_easy_setopt((h), CURLOPT_HTTP_VERSION, (long)CURL_HTTP_VERSION_1_1);  \
  } while (0)
#else
#define UPDATER_SET_PROTOCOLS(h)                                               \
  do {                                                                         \
    curl_easy_setopt((h), CURLOPT_PROTOCOLS, UPD_PROTO_MASK);                  \
    curl_easy_setopt((h), CURLOPT_REDIR_PROTOCOLS, CURLPROTO_HTTPS);           \
    curl_easy_setopt((h), CURLOPT_HTTP_VERSION, (long)CURL_HTTP_VERSION_1_1);  \
  } while (0)
#endif

static size_t write_callback(void *contents, size_t size, size_t nmemb,
                             void *userp) {
  size_t realsize = size * nmemb;
  http_response_t *mem = (http_response_t *)userp;
  if (mem->size + realsize + 1 > UPDATE_MAX_MANIFEST) return 0;

  char *ptr = realloc(mem->buffer, mem->size + realsize + 1);
  if (ptr == NULL) {
    printf("ERROR: not enough memory (realloc returned NULL)\n");
    return 0;
  }

  mem->buffer = ptr;
  memcpy(&(mem->buffer[mem->size]), contents, realsize);
  mem->size += realsize;
  mem->buffer[mem->size] = 0;

  return realsize;
}
/* An archive download, counted: CURLOPT_MAXFILESIZE_LARGE only sees a
 * declared Content-Length on older curl (Rocky 8). */
typedef struct {
  FILE *fp;
  curl_off_t n;
} capped_file_t;

static size_t write_file_callback(void *ptr, size_t size, size_t nmemb, void *userp) {
  capped_file_t *cf = (capped_file_t *)userp;
  size_t real = size * nmemb;
  if (cf->n + (curl_off_t)real > (curl_off_t)UPDATE_MAX_ARCHIVE) return 0;
  cf->n += (curl_off_t)real;
  return fwrite(ptr, 1, real, cf->fp);
}

/* Set around a manifest read made from the event loop (see
 * UPGRADE_QUICK_TIMEOUT); 0 = the full budget. */
static long g_fetch_quick = 0;

static void updater_set_timeouts(CURL *h) {
  curl_easy_setopt(h, CURLOPT_CONNECTTIMEOUT, g_fetch_quick ? 5L : 30L);
  curl_easy_setopt(h, CURLOPT_TIMEOUT,
                   g_fetch_quick ? g_fetch_quick : UPDATE_FETCH_TIMEOUT);
#if LIBCURL_VERSION_NUM >= 0x075700 /* 7.87.0: CURLOPT_QUICK_EXIT */
  /* M-27: see irchub hub_update.c curl_common. */
  if (g_fetch_quick) (void)curl_easy_setopt(h, CURLOPT_QUICK_EXIT, 1L);
#endif
}

static bool fetch_url(const char *url, http_response_t *response) {
  /* Always a NUL-terminated buffer: an empty 200 body never reaches the
   * callback, and callers strlen() what comes back. */
  response->buffer = malloc(1);
  response->size = 0;
  if (!response->buffer) return false;
  response->buffer[0] = '\0';

  CURL *curl_handle = curl_easy_init();
  if (!curl_handle) return false;

  curl_easy_setopt(curl_handle, CURLOPT_URL, url);
  curl_easy_setopt(curl_handle, CURLOPT_WRITEFUNCTION, write_callback);
  curl_easy_setopt(curl_handle, CURLOPT_WRITEDATA, (void *)response);
  curl_easy_setopt(curl_handle, CURLOPT_USERAGENT, "ircbot-updater/1.0");
  curl_easy_setopt(curl_handle, CURLOPT_FOLLOWLOCATION, 1L);
  curl_easy_setopt(curl_handle, CURLOPT_SSL_VERIFYPEER, 1L);
  curl_easy_setopt(curl_handle, CURLOPT_SSL_VERIFYHOST, 2L);
  /* Fail-closed transport: a 404 page is not a manifest.  Without
   * FAILONERROR curl reports CURLE_OK for a 4xx/5xx and hands the error body
   * to the caller, which is how a missing release tree reached the signature
   * check as "release manifest signature INVALID" instead of a clean
   * "not found".  The protocol allow-list keeps a redirect from walking the
   * updater onto scp://, ftp:// or any other scheme curl was built with. */
  curl_easy_setopt(curl_handle, CURLOPT_FAILONERROR, 1L);
  UPDATER_SET_PROTOCOLS(curl_handle);
  (void)ca_curl_apply(curl_handle);
  updater_set_timeouts(curl_handle);

  CURLcode res = curl_easy_perform(curl_handle);
  curl_easy_cleanup(curl_handle);

  /* An empty manifest or signature is a failed fetch, not a document. */
  return res == CURLE_OK && response->size > 0;
}

/* A stage reports how far it has got in the note of its status line: "72%" while it
 * fetches, "40% 18 of 45 files" while make runs, "~60% 120 of 200 crates" while cargo
 * runs, whose crates differ too much in size for more than an estimate. */
static void stage_say(const char *phase, const char *code, const char *note);
static void stage_build_tick(void);
static bool g_stage_fetching = false;     /* in the stage child, during its download */
static const char *g_stage_build = NULL;  /* in the stage child, during its build */

static int stage_fetch_tick(void *data, curl_off_t total, curl_off_t now, curl_off_t ut,
                            curl_off_t un) {
  (void)data;
  (void)ut;
  (void)un;
  static int last = -1;
  time_t t = time(NULL);
  if (total <= 0 || t - g_fetch_said < 2) return 0;
  int pct = (int)(now * 100 / total);
  if (pct == last) return 0;
  last = pct;
  g_fetch_said = t;
  char note[16];
  usnprintf(note, sizeof(note), "%d%%", pct);
  stage_say("fetching", "", note);
  return 0;
}

static bool download_file(const char *url, const char *outfile) {
  CURL *curl = curl_easy_init();
  if (!curl) return false;

  int ofd = open(outfile, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
  FILE *fp = ofd >= 0 ? fdopen(ofd, "wb") : NULL;
  if (!fp) {
    if (ofd >= 0) close(ofd);
    curl_easy_cleanup(curl);
    return false;
  }

  capped_file_t cf = {fp, 0};
  curl_easy_setopt(curl, CURLOPT_URL, url);
  curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, write_file_callback);
  curl_easy_setopt(curl, CURLOPT_WRITEDATA, &cf);
  curl_easy_setopt(curl, CURLOPT_MAXFILESIZE_LARGE, (curl_off_t)UPDATE_MAX_ARCHIVE);
  curl_easy_setopt(curl, CURLOPT_USERAGENT, "ircbot-updater/1.0");
  curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 1L);
  curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 1L);
  curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 2L);
  /* Fail-closed transport: a 404 page is not a manifest.  Without
   * FAILONERROR curl reports CURLE_OK for a 4xx/5xx and hands the error body
   * to the caller, which is how a missing release tree reached the signature
   * check as "release manifest signature INVALID" instead of a clean
   * "not found".  The protocol allow-list keeps a redirect from walking the
   * updater onto scp://, ftp:// or any other scheme curl was built with. */
  curl_easy_setopt(curl, CURLOPT_FAILONERROR, 1L);
  UPDATER_SET_PROTOCOLS(curl);
  (void)ca_curl_apply(curl);
  updater_set_timeouts(curl);
  if (g_stage_fetching) {
    curl_easy_setopt(curl, CURLOPT_XFERINFOFUNCTION, stage_fetch_tick);
    curl_easy_setopt(curl, CURLOPT_NOPROGRESS, 0L);
  }

  CURLcode res = curl_easy_perform(curl);
  curl_easy_cleanup(curl);
  bool ok = (fclose(fp) == 0) && res == CURLE_OK;
  if (!ok) remove(outfile);
  return ok;
}

static bool verify_sha256(const char *filepath, const char *expected_hash) {
  unsigned char hash[EVP_MAX_MD_SIZE];
  unsigned int hash_len;
  EVP_MD_CTX *ctx;
  const EVP_MD *md;

  ctx = EVP_MD_CTX_new();
  md = EVP_sha256();
  if (ctx == NULL || md == NULL) {
    EVP_MD_CTX_free(ctx);
    return false;
  }
  if (1 != EVP_DigestInit_ex(ctx, md, NULL)) {
    EVP_MD_CTX_free(ctx);
    return false;
  }

  FILE *f = fopen(filepath, "rb");
  if (!f) {
    EVP_MD_CTX_free(ctx);
    return false;
  }
  unsigned char buffer[4096];
  size_t bytes_read = 0;
  for (;;) {
    bytes_read = fread(buffer, 1, sizeof(buffer), f);
    int err = errno;
    if (bytes_read && EVP_DigestUpdate(ctx, buffer, bytes_read) != 1) {
      EVP_MD_CTX_free(ctx);
      fclose(f);
      return false;
    }
    if (ferror(f)) {
      if (err == EINTR) {
        clearerr(f);
        continue;
      }
      EVP_MD_CTX_free(ctx);
      fclose(f);
      return false;
    }
    if (feof(f)) break;
  }
  if (1 != EVP_DigestFinal_ex(ctx, hash, &hash_len)) {
    EVP_MD_CTX_free(ctx);
    fclose(f);
    return false;
  }
  EVP_MD_CTX_free(ctx);
  fclose(f);

  char hex_hash[EVP_MAX_MD_SIZE * 2 + 1];
  int offset = 0;
  for (unsigned int i = 0; i < hash_len; i++) {
    int written = usnprintf(hex_hash + offset,
                           sizeof(hex_hash) - (size_t)offset,
                           "%02x", hash[i]);
    if (written > 0)
      offset += written;
  }
  hex_hash[offset] = '\0';

  return (strcasecmp(hex_hash, expected_hash) == 0);
}

static bool validate_dependency_name(const char *dep) {
  if (!dep || strlen(dep) == 0) return false;
  if (strlen(dep) > 64) return false;
  if (dep[0] == '-') return false; /* pkg-config / gcc would read it as an option */

  for (const char *p = dep; *p; p++) {
    if (!isalnum((unsigned char)*p) && *p != '-' && *p != '_' && *p != '.' && *p != '+') {
      return false;
    }
  }
  return true;
}

static bool check_dependency(const char *dep) {
  if (!validate_dependency_name(dep)) {
      return false;
  }

  char command[256];

  if (strcmp(dep, "gcc") == 0 || strcmp(dep, "make") == 0 ||
      strcmp(dep, "tar") == 0 || strcmp(dep, "bash") == 0 ||
      strcmp(dep, "cargo") == 0 || strcmp(dep, "rustc") == 0) {
    usnprintf(command, sizeof(command), "command -v %s >/dev/null 2>&1", dep);
  } else {
    usnprintf(command, sizeof(command),
             "pkg-config --exists %s >/dev/null 2>&1 || "
             "echo '#include <%s.h>' | gcc -E - >/dev/null 2>&1",
             dep, dep);
  }
  return (system(command) == 0);
}

static bool sanitize_filename(const char *input, char *output, size_t output_size) {
  if (!input || !output || output_size == 0) return false;

  /* Refuse, never strip: "a/b.tar.gz" must not become "ab.tar.gz". */
  size_t len = 0;
  for (const char *p = input; *p; p++) {
    if (!(isalnum((unsigned char)*p) || *p == '-' || *p == '_' || *p == '.') ||
        len >= output_size - 1) {
      output[0] = '\0';
      return false;
    }
    output[len++] = *p;
  }
  output[len] = '\0';

  return len >= 8 && strcmp(output + len - 7, ".tar.gz") == 0;
}

/* Test hook, compiled in only with -DIRC_TEST_HOOKS (the testnet's builds;
 * never a release or a plain `make`): a non-empty IRCBOT_UPDATE_BASE
 * overrides the compiled release ROOT (BOT_UPDATE_BASE) so the sandbox can
 * read a local ircbot-releases tree over file://, and IRCBOT_UPDATE_PUBKEY
 * then names the throwaway key that signs it.  A production binary has no
 * code that reads either: its root and key are the compiled-in ones, so
 * nobody who can set the daemon's environment can point it at their own
 * signed releases.  Nothing a hub sends can set or move the root either. */
#ifdef IRC_TEST_HOOKS
static const char *updater_env_base(void) {
  const char *b = getenv("IRCBOT_UPDATE_BASE");
  return (b && b[0]) ? b : NULL;
}
#else
static const char *updater_env_base(void) { return NULL; }
#endif

/* The release tree <root>/<variant> the next manifest read uses; "" = this
 * build's own variant.  A hub-driven run or -checkupdate names the variant
 * (updater_set_tree); the root is never the hub's to choose. */
static char g_update_tree[600];

static bool updater_set_tree(const char *variant) {
  const char *root = updater_env_base();
  if (!root) root = BOT_UPDATE_BASE;
  if (!variant || !variant[0] || strlen(variant) > 7 ||
      strpbrk(variant, "/;|&`$ \t\r\n"))
    return false;
  return usnprintf(g_update_tree, sizeof(g_update_tree), "%s/%s", root,
                  variant) < (int)sizeof(g_update_tree);
}

/* An https:// URL whose host is exactly github.com, githubusercontent.com or
 * a subdomain of it (raw. for manifests; downloads redirect to objects.).
 * "Contains github.com" let https://evil.example/github.com through; userinfo
 * (github.com@evil.example) is refused outright. */
static bool url_host_trusted(const char *url) {
  if (strncmp(url, "https://", 8) != 0) return false;
  const char *h = url + 8;
  /* No '@' anywhere in the authority: a ':' before it would hide userinfo
   * (https://github.com:x@evil.example/, review 2026-12-13 UT-1). */
  size_t alen = strcspn(h, "/?#");
  if (memchr(h, '@', alen)) return false;
  size_t n = strcspn(h, "/:?#");
  static const char gh[] = "github.com", ghu[] = "githubusercontent.com";
  if (n == sizeof(gh) - 1 && strncasecmp(h, gh, n) == 0) return true;
  if (n == sizeof(ghu) - 1 && strncasecmp(h, ghu, n) == 0) return true;
  return n > sizeof(ghu) && h[n - sizeof(ghu)] == '.' &&
         strncasecmp(h + n - (sizeof(ghu) - 1), ghu, sizeof(ghu) - 1) == 0;
}

static bool validate_url(const char *url) {
  if (!url) return false;
  /* Reject shell metacharacters regardless of source. */
  if (strstr(url, ";") || strstr(url, "|") || strstr(url, "&") ||
      strstr(url, "`") || strstr(url, "$")) {
    return false;
  }
  /* Local-source override: accept only URLs under the configured base. */
  const char *ebase = updater_env_base();
  if (ebase && strncmp(url, ebase, strlen(ebase)) == 0) {
    return true;
  }
  return url_host_trusted(url);
}

/* Fetch the release manifest AND its detached Ed25519 signature, then verify
 * the signature against the compiled-in public key (BOT_UPDATE_PUBKEY_B64)
 * over the EXACT manifest bytes received.  Returns the verified, NUL-terminated
 * manifest text on success (caller frees); returns NULL on ANY failure and
 * sets *err to a short human-readable reason.  Fail-closed: an unconfigured,
 * unreachable, or invalid signature all yield NULL so no unauthenticated
 * manifest is ever parsed, downloaded from, or executed. */
static char *fetch_verified_manifest(const char **err) {
  *err = NULL;

  /* Pinned key.  Only a test-hooks build (see updater_env_base) takes a
   * throwaway key from IRCBOT_UPDATE_PUBKEY, and only alongside
   * IRCBOT_UPDATE_BASE. */
  const char *pubkey_b64 = BOT_UPDATE_PUBKEY_B64;
#ifdef IRC_TEST_HOOKS
  if (updater_env_base()) {
    const char *ep = getenv("IRCBOT_UPDATE_PUBKEY");
    if (ep && ep[0]) pubkey_b64 = ep;
  }
#endif

  /* Empty pinned key = updater intentionally disabled. */
  if (pubkey_b64[0] == '\0') {
    *err = "self-updater disabled (no signing key configured)";
    return NULL;
  }

  /* Decode the Ed25519 public key (must be exactly 32 raw bytes). */
  int publen = 0;
  unsigned char *pub = base64_decode(pubkey_b64, &publen);
  if (!pub || publen != 32) {
    if (pub) free(pub);
    *err = "configured update public key is malformed";
    return NULL;
  }

  /* Fetch the manifest. */
  http_response_t man;
  man.buffer = NULL;
  man.size = 0;
  if (!g_update_tree[0] && !updater_set_tree(updater_host_variant())) {
    free(pub);
    *err = "release base URL too long";
    return NULL;
  }
  char man_url[1024], sig_url[1024];
  usnprintf(man_url, sizeof(man_url), "%s/releases.txt", g_update_tree);
  usnprintf(sig_url, sizeof(sig_url), "%s/releases.sig", g_update_tree);
  if (!fetch_url(man_url, &man)) {
    free(pub);
    if (man.buffer) free(man.buffer);
    *err = "failed to download release manifest";
    return NULL;
  }

  /* Fetch the detached signature (base64 of 64 raw bytes). */
  http_response_t sig;
  sig.buffer = NULL;
  sig.size = 0;
  if (!fetch_url(sig_url, &sig)) {
    free(pub);
    if (man.buffer) free(man.buffer);
    if (sig.buffer) free(sig.buffer);
    *err = "failed to download release signature (releases.txt.sig)";
    return NULL;
  }

  int siglen = 0;
  unsigned char *sigbytes = base64_decode(sig.buffer, &siglen);
  bool ok = (sigbytes && siglen == 64 &&
             crypto_ed25519_verify(pub, (const unsigned char *)man.buffer,
                                   man.size, sigbytes));

  free(pub);
  if (sigbytes) free(sigbytes);
  if (sig.buffer) free(sig.buffer);

  if (!ok) {
    if (man.buffer) free(man.buffer);
    *err = "release manifest " UPD_MARK_SIG " — possible tampering";
    return NULL;
  }
  return man.buffer; /* verified manifest; caller frees */
}

void updater_check_for_updates(bot_state_t *state, const char *nick) {
  log_message(L_DEBUG, state, "[DEBUG] updater_check_for_updates called.\n");

  const char *verr = NULL;
  /* A hub PREPARE/COMMIT may have left the other variant's tree set. */
  if (!updater_set_tree(updater_host_variant())) {
    irc_printf(state, "PRIVMSG %s :Update check failed: release base URL too long.\r\n", nick);
    return;
  }
  /* On the event loop: quick budget, like the hub PREPARE check (RUP-A6). */
  g_fetch_quick = UPGRADE_QUICK_TIMEOUT;
  char *manifest = fetch_verified_manifest(&verr);
  g_fetch_quick = 0;
  if (!manifest) {
    irc_printf(state, "PRIVMSG %s :Update check failed: %s.\r\n",
               nick, verr ? verr : "unknown error");
    return;
  }
  char *manifest_buf = manifest; /* verified bytes; parsed and freed below */

  irc_printf(state, "PRIVMSG %s :--- Available Updates (Current: %s) ---\r\n",
             nick, BOT_VERSION);
  char *saveptr_line;
  char *line = strtok_r(manifest_buf, "\n", &saveptr_line);
  int updates_found = 0;

  while (line) {
    if (line[0] == '#') {
      line = strtok_r(NULL, "\n", &saveptr_line);
      continue;
    }

    char version[64], date[64], url[512], hash[128], deps[256];
    if (usscanf(line, "%63s %63s %511s %127s %255s", version, date, url, hash,
               deps) == 5) {
      if (updater_version_cmp(version, BOT_VERSION) > 0) {
        updates_found++;
        char deps_status[512] = "[OK]";
        bool all_deps_ok = true;

        char deps_copy[256];
        usnprintf(deps_copy, sizeof(deps_copy), "%s", deps);
        char *saveptr_dep;
        char *dep = strtok_r(deps_copy, ",", &saveptr_dep);

        while (dep) {
          if (strcasecmp(dep, "none") != 0 && !check_dependency(dep)) {
            if (all_deps_ok) {
              usnprintf(deps_status, sizeof(deps_status), "[FAILED: %s", dep);
            } else {
              strncat(deps_status, ", ",
                      sizeof(deps_status) - strlen(deps_status) - 1);
              strncat(deps_status, dep,
                      sizeof(deps_status) - strlen(deps_status) - 1);
            }
            all_deps_ok = false;
          }
          dep = strtok_r(NULL, ",", &saveptr_dep);
        }
        if (!all_deps_ok)
          strncat(deps_status, "]",
                  sizeof(deps_status) - strlen(deps_status) - 1);

        irc_printf(state, "PRIVMSG %s :%s (%s) - Dependencies: %s\r\n", nick,
                   version, date, deps_status);
      }
    }
    line = strtok_r(NULL, "\n", &saveptr_line);
  }

  if (updates_found == 0) {
    irc_printf(state, "PRIVMSG %s :Bot is up-to-date.\r\n", nick);
  } else {
    irc_printf(
        state,
        "PRIVMSG %s :To upgrade, type: update <version>. IE: update v2.0.0\r\n",
        nick);
  }

  free(manifest_buf);
}

/* ircbot -checkupdate [variant]: fetch the release manifest and its signature
 * exactly as a hub-driven upgrade does — the release tree <base>/<variant>,
 * the compiled-in base and pinned key unless IRCBOT_UPDATE_BASE says
 * otherwise — verify one against the other, and report.  Nothing past the
 * manifest is downloaded and nothing is installed, so an operator (or the
 * testnet) can prove a host reaches and trusts the real release channel —
 * TLS, CA store, pinned key — without upgrading anything.  0 = verified. */
int updater_check_cli(const char *variant) {
  const char *want = (variant && variant[0]) ? variant : updater_host_variant();
  if (strpbrk(want, "/;|&`$ \t\r\n") || strlen(want) > 7) {
    printf("checkupdate: FAIL malformed variant\n");
    return 1;
  }
  if (!updater_set_tree(want)) {
    printf("checkupdate: FAIL release base URL too long\n");
    return 1;
  }
  const char *verr = NULL;
  char *manifest = fetch_verified_manifest(&verr);
  if (!manifest) {
    printf("checkupdate: FAIL %s (%s)\n", verr ? verr : "manifest fetch failed",
           g_update_tree);
    return 1;
  }
  int rows = 0;
  char newest[64] = "";
  char *saveptr = NULL;
  for (char *line = strtok_r(manifest, "\n", &saveptr); line;
       line = strtok_r(NULL, "\n", &saveptr)) {
    char version[64];
    if (line[0] == '#' || usscanf(line, "%63s", version) != 1) continue;
    rows++;
    if (!newest[0] || updater_version_cmp(version, newest) > 0)
      usnprintf(newest, sizeof(newest), "%s", version);
  }
  free(manifest);
  printf("checkupdate: OK %s manifest verified: %d release row(s), newest %s, "
         "running %s\n",
         want, rows, newest[0] ? newest : "-", BOT_VERSION);
  return 0;
}

void updater_perform_upgrade(bot_state_t *state, const char *nick,
                             const char *version_to_install) {
  log_message(L_DEBUG, state,
              "[DEBUG] updater_perform_upgrade called for %s.\n",
              version_to_install);

  /* Downgrade protection: refuse to install anything older than the running
   * build, defeating a replay of an old (but validly signed) manifest that
   * points at a known-vulnerable version. */
  if (updater_version_cmp(version_to_install, BOT_VERSION) < 0) {
    irc_printf(state,
               "PRIVMSG %s :Refusing downgrade: %s is older than the running "
               "version %s.\r\n",
               nick, version_to_install, BOT_VERSION);
    return;
  }

  /* One install path: the same checks, staging, script and failback as a
   * hub-driven upgrade, with this id instead of a run's.  On success this does
   * not return. */
  char id[64];
  usnprintf(id, sizeof(id), "local-%lld", (long long)time(NULL));
  irc_printf(state, "PRIVMSG %s :Installing %s...\r\n", nick, version_to_install);
  const char *err = NULL;
  if (!updater_hub_commit(state, id, version_to_install, "", false, &err))
    irc_printf(state, "PRIVMSG %s :Upgrade aborted: %s.\r\n", nick,
               err ? err : "unknown error");
}

/* ======================================================================
 * Hub-driven upgrade (CMD_UPGRADE_COMMIT)
 *
 * A hub-configured bot never upgrades itself from an IRC command (see the
 * gate in commands.c); its hub drives the whole network in a rolling plan.
 * This entry point is kept PARALLEL to updater_perform_upgrade() rather than
 * folded into it: that function's QUIT/exec sequence is delicate and is still
 * the entire story for standalone bots, while this path differs in nearly
 * every other respect —
 *   - no admin nick to answer: progress goes to the log, and the outcome to
 *     the hub as CMD_UPGRADE_RESULT after the restart,
 *   - the artifact is chosen by {kind,arch,libc} rather than "first row with
 *     this version" — a prebuilt binary matching this host beats a source
 *     build (Task 5), and a source build needs its dependencies present,
 *   - the old binary and config are RETAINED as <exe>.prev / <config>.prev,
 *     never deleted, so the hub can order a rollback after the new build is
 *     already running (Task 4).
 * ====================================================================== */

/* Byte-copy with an explicit mode.  Used for the config snapshot, where the
 * original must stay in place (the binary is renamed instead). */
static bool copy_file(const char *src, const char *dst, mode_t mode) {
  int in = open(src, O_RDONLY | O_CLOEXEC);
  if (in < 0) return false;
  int out = open(dst, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, mode);
  if (out < 0) {
    close(in);
    return false;
  }
  (void)fchmod(out, mode); /* an existing dst keeps its old mode otherwise */
  char buf[8192];
  bool ok = true;
  ssize_t n;
  while ((n = read(in, buf, sizeof(buf))) > 0) {
    ssize_t off = 0;
    while (off < n) {
      ssize_t w = write(out, buf + off, (size_t)(n - off));
      if (w <= 0) {
        ok = false;
        break;
      }
      off += w;
    }
    if (!ok) break;
  }
  if (n < 0) ok = false;
  if (ok && fsync(out) != 0) ok = false;
  close(in);
  if (close(out) != 0) ok = false;
  if (!ok) remove(dst);
  return ok;
}

/* One artifact row of the release manifest.  Columns 1-5 are the legacy
 * format the standalone updater already parses; 6-9 were appended for the
 * network upgrade and are absent from older manifests, which is why they
 * default to a source build that fits anything. */
typedef struct {
  char version[64];
  char url[512];
  char hash[128];
  char deps[256];
  char kind[8];     /* bin | src              */
  char arch[32];    /* x86_64 | any           */
  char libc[16];    /* gnu | musl | any       */
  char min_from[64];/* oldest version this may upgrade FROM; '*' = any */
  char cpu[256];    /* CPU features it needs, "-" = none (column 10)    */
  unsigned long long size; /* archive + unpacked bytes (column 11), 0 = unknown */
  char libc_min[16]; /* a gnu row's minimum glibc (column 12), "-" = none */
  char needs[512];   /* a gnu row's libraries + versions (column 13), "-" = none */
} manifest_row_t;

/* Candidates manifest_candidates() keeps per version: gnu, static, src, with
 * room for a manifest that lists more than one of a kind. */
#define MANIFEST_CANDIDATES_MAX 8

/* The variant whose tree manifest_select() is reading, for its reasons. */
static const char *g_select_variant = NULL;

/* Is CPU feature `f` present, per /proc/cpuinfo ("flags" on x86_64,
 * "Features" on aarch64; "neon" is that file's "asimd")?  A host whose
 * cpuinfo cannot be read is not refused here: the staged -selftest and the
 * upgrade script's watchdog still stand between it and a build it cannot
 * run. */
static bool host_cpu_has(const char *f) {
  static char flags[8192];
  static bool loaded = false;
  if (!loaded) {
    loaded = true;
    FILE *fp = fopen("/proc/cpuinfo", "r");
    if (fp) {
      char line[8192];
      while (fgets(line, sizeof(line), fp)) {
        if (strncmp(line, "flags", 5) != 0 && strncmp(line, "Features", 8) != 0)
          continue;
        const char *colon = strchr(line, ':');
        if (!colon) continue;
        usnprintf(flags, sizeof(flags), " %s", colon + 1);
        flags[strcspn(flags, "\r\n")] = '\0';
        size_t fl = strlen(flags);
        if (fl + 1 < sizeof(flags)) {
          flags[fl] = ' ';
          flags[fl + 1] = '\0';
        }
        break;
      }
      fclose(fp);
    }
  }
  if (!flags[0]) return true;
  if (strcmp(f, "neon") == 0) f = "asimd";
  char needle[80];
  usnprintf(needle, sizeof(needle), " %s ", f);
  return strstr(flags, needle) != NULL;
}

/* The first CPU feature a row's column 10 names that this host lacks, or
 * NULL.  Entries are comma-separated; "arch:feature" applies only on that
 * arch. */
static const char *row_cpu_missing(const manifest_row_t *r) {
  static char miss[64];
  if (!r->cpu[0] || strcmp(r->cpu, "-") == 0) return NULL;
  char arch[32];
  updater_host_arch(arch, sizeof(arch));
  char work[256];
  usnprintf(work, sizeof(work), "%s", r->cpu);
  char *save = NULL;
  for (char *e = strtok_r(work, ",", &save); e; e = strtok_r(NULL, ",", &save)) {
    const char *feat = e;
    char *colon = strchr(e, ':');
    if (colon) {
      *colon = '\0';
      if (strcasecmp(e, arch) != 0) continue;
      feat = colon + 1;
    }
    if (!feat[0] || host_cpu_has(feat)) continue;
    usnprintf(miss, sizeof(miss), "%s", feat);
    return miss;
  }
  return NULL;
}

/* Does this row's {arch,libc} fit the running host?  `why` (may be NULL)
 * says what does not.  A binary row with libc "any" is a static Linux build:
 * only Linux hosts (gnu / musl) take it; a source row with "any" fits every
 * host.  A gnu row whose libc_min is newer than this host's known glibc is
 * skipped without a download; an unknown glibc (a static build asking) leaves
 * it to -selftest.  As irchub. */
static bool row_fits_host(const manifest_row_t *r, char *why, size_t why_size) {
  char arch[32], libc[16];
  updater_host_arch(arch, sizeof(arch));
  updater_host_libc(libc, sizeof(libc));
  if (why && why_size) why[0] = '\0';
  if (strcmp(r->arch, "any") != 0 && strcasecmp(r->arch, arch) != 0) {
    if (why) usnprintf(why, why_size, "no artifact for this host arch/libc");
    return false;
  }
  bool linux_host = strcmp(libc, "gnu") == 0 || strcmp(libc, "musl") == 0;
  bool bin = strcasecmp(r->kind, "bin") == 0;
  if (strcmp(r->libc, "any") == 0 ? (bin && !linux_host) : strcasecmp(r->libc, libc) != 0) {
    if (why) usnprintf(why, why_size, "no artifact for this host arch/libc");
    return false;
  }
  const char *g = host_glibc();
  if (bin && strcasecmp(r->libc, "gnu") == 0 && g && r->libc_min[0] && strcmp(r->libc_min, "-") != 0 &&
      updater_version_cmp(g, r->libc_min) < 0) {
    if (why) usnprintf(why, why_size, "this host's glibc %s is older than the gnu build's %s", g, r->libc_min);
    return false;
  }
  /* Column 13: every library the gnu build needs, with the versions it
   * requires, present here — read from the host's own files, nothing
   * downloaded (plan §4a). */
  char miss[320];
  if (bin && strcmp(r->libc, "any") != 0 && !en_check(r->needs, miss, sizeof(miss))) {
    if (why) usnprintf(why, why_size, "the gnu build needs %s", miss);
    return false;
  }
  return true;
}

/* A candidate's rank: the host's own libc's build first (gnu: distro-patched
 * shared libraries), then the static Linux build, then source. */
static int row_rank(const manifest_row_t *r) {
  if (strcasecmp(r->kind, "bin") != 0) return 2;
  return strcmp(r->libc, "any") == 0 ? 1 : 0;
}

/* What a candidate is called in logs: gnu, static or src. */
static const char *row_label(const manifest_row_t *r) {
  int k = row_rank(r);
  return k == 0 ? "gnu" : k == 1 ? "static" : "src";
}

/* Every dependency the row names must be present (source builds only; a
 * prebuilt binary carries "none").  failed is filled with the missing ones. */
static bool row_deps_ok(const manifest_row_t *r, char *failed, size_t failed_size) {
  if (failed && failed_size) failed[0] = '\0';
  if (strcasecmp(r->deps, "none") == 0) return true;
  char deps_copy[256];
  usnprintf(deps_copy, sizeof(deps_copy), "%s", r->deps);
  bool all_ok = true;
  char *saveptr = NULL;
  for (char *dep = strtok_r(deps_copy, ",", &saveptr); dep;
       dep = strtok_r(NULL, ",", &saveptr)) {
    if (check_dependency(dep)) continue;
    if (failed && failed_size) {
      if (!all_ok) strncat(failed, ", ", failed_size - strlen(failed) - 1);
      strncat(failed, dep, failed_size - strlen(failed) - 1);
    }
    all_ok = false;
  }
  return all_ok;
}

/* Every artifact for `version` this host can take, best first (row_rank: the
 * host's own libc's build, the static build, a source tarball whose build
 * dependencies are installed; manifest order within a rank) into
 * rows[0..max).  `manifest` is consumed (strtok_r); reason explains an empty
 * result.  The caller tries them in turn: the first whose download, hash and
 * -selftest pass is installed (irchub plan §2). */
static int manifest_candidates(char *manifest, const char *version, manifest_row_t *rows, int max,
                               char *reason, size_t reason_size) {
  int n = 0;
  char missing[256] = "";
  usnprintf(reason, reason_size, "requested version is not in the manifest");

  char *saveptr = NULL;
  for (char *line = strtok_r(manifest, "\n", &saveptr); line;
       line = strtok_r(NULL, "\n", &saveptr)) {
    if (line[0] == '#' || line[0] == '\0') continue;

    manifest_row_t row;
    memset(&row, 0, sizeof(row));
    char date[64];
    /* Columns 6-12 are optional: an older 5-column manifest yields a source
     * artifact that fits any host and may be installed from any version. */
    usnprintf(row.kind, sizeof(row.kind), "src");
    usnprintf(row.arch, sizeof(row.arch), "any");
    usnprintf(row.libc, sizeof(row.libc), "any");
    usnprintf(row.min_from, sizeof(row.min_from), "*");
    usnprintf(row.cpu, sizeof(row.cpu), "-");
    usnprintf(row.libc_min, sizeof(row.libc_min), "-");
    usnprintf(row.needs, sizeof(row.needs), "-");
    int f = usscanf(line, "%63s %63s %511s %127s %255s %7s %31s %15s %63s %255s %llu %15s %511s",
                   row.version, date, row.url, row.hash, row.deps, row.kind,
                   row.arch, row.libc, row.min_from, row.cpu, &row.size, row.libc_min, row.needs);
    if (f < 5) continue;
    if (!version_eq(row.version, version)) continue;

    if (!validate_url(row.url)) {
      usnprintf(reason, reason_size, "manifest: " UPD_MARK_URL);
      continue;
    }
    char nofit[400];
    if (!row_fits_host(&row, nofit, sizeof(nofit))) {
      usnprintf(reason, reason_size, "%s", nofit);
      continue;
    }
    const char *lacks = row_cpu_missing(&row);
    if (lacks) {
      usnprintf(reason, reason_size, "this CPU lacks %s, which the %s build needs",
               lacks, g_select_variant ? g_select_variant : updater_host_variant());
      continue;
    }
    if (strcmp(row.min_from, "*") != 0 &&
        updater_version_cmp(BOT_VERSION, row.min_from) < 0) {
      usnprintf(reason, reason_size,
               "running version is below the artifact's min_from %s",
               row.min_from);
      continue;
    }
    if (n >= max) continue; /* cheap cut first: deps fork shells */
    if (!row_deps_ok(&row, missing, sizeof(missing))) {
      usnprintf(reason, reason_size, "missing build dependencies: %s", missing);
      continue;
    }
    /* Insert after every row of the same or a better rank (stable). */
    int at = n;
    while (at > 0 && row_rank(&rows[at - 1]) > row_rank(&row)) {
      rows[at] = rows[at - 1];
      at--;
    }
    rows[at] = row;
    n++;
  }

  if (n) reason[0] = '\0';
  return n;
}

/* The best candidate alone (the checks that only need to know one fits). */
static bool manifest_select(char *manifest, const char *version,
                            manifest_row_t *out, char *reason,
                            size_t reason_size) {
  manifest_row_t rows[MANIFEST_CANDIDATES_MAX];
  int n = manifest_candidates(manifest, version, rows, MANIFEST_CANDIDATES_MAX, reason, reason_size);
  if (n > 0) *out = rows[0];
  return n > 0;
}

/* The checks a hub-driven upgrade needs that touch no network: version
 * order, the variant, min_from and the unattended-restart prerequisites.
 * The same version is only "already running" when the variant matches too —
 * a different variant is a switch between the C and Rust builds. */
static bool hub_local_check(const bot_state_t *state, const char *target_ver,
                            const char *want_variant, const char *min_from,
                            char *reason, size_t reason_size) {
  if (!want_variant[0] || strpbrk(want_variant, "/;|&`$ \t\r\n") ||
      strlen(want_variant) > 7) {
    usnprintf(reason, reason_size, "rejected malformed variant from hub");
    return false;
  }
  /* Same downgrade guard as the standalone path: a validly signed but stale
   * manifest must not be able to walk us back onto a known-bad build. */
  int cmp = updater_version_cmp(target_ver, BOT_VERSION);
  if (cmp < 0) {
    usnprintf(reason, reason_size, "target is older than the running version");
    return false;
  }
  if (cmp == 0 && strcmp(want_variant, updater_host_variant()) == 0) {
    usnprintf(reason, reason_size, "already running the target version");
    return false;
  }
  if (updater_version_cmp(target_ver, UPGRADE_TARGET_MIN) < 0) {
    usnprintf(reason, reason_size,
              "target predates " UPGRADE_TARGET_MIN ", the oldest the mesh links with");
    return false;
  }
  if (min_from && min_from[0] && strcmp(min_from, "*") != 0 &&
      updater_version_cmp(BOT_VERSION, min_from) < 0) {
    /* The hub walks the intermediate releases when it sees this. */
    usnprintf(reason, reason_size,
             "running version is below the target's min_from");
    return false;
  }
  /* An unattended restart needs the machine-bound password file; without it
   * the new binary would stop at a password prompt with nobody to answer. */
  if (access(PASS_FILE, R_OK) != 0) {
    usnprintf(reason, reason_size, "no " PASS_FILE "; cannot restart unattended");
    return false;
  }
  if (state->executable_path[0] != '/') {
    usnprintf(reason, reason_size, "executable path is not absolute");
    return false;
  }
  return true;
}

/* Point the updater at the tree a hub-driven run names: <root>/<variant>.
 * The run picks only the variant — that is what lets one network-wide run
 * leave each node on its own kind of build, and lets an admin move a node
 * from the C build to the Rust one.  The root is this build's own (or the
 * operator's env override): the only tree its pinned key can verify. */
static bool hub_set_tree(const char *want_variant, char *reason,
                         size_t reason_size) {
  if (!updater_set_tree(want_variant)) {
    usnprintf(reason, reason_size, "rejected malformed release variant");
    return false;
  }
  return true;
}

/* CMD_UPGRADE_PREPARE.  Everything COMMIT will need short of the download is
 * checked here — the signed manifest for the wanted build must verify and
 * list an artifact for this host.  A node that answers "ready" and then fails
 * at COMMIT is what turns a routine run into an abort, so the question is
 * asked in full up front. */
/* ---- Preflight (PREPARE) -----------------------------------------------
 * Can this host take the build at all?  Asked before anything changes, so a
 * full disk or a read-only directory is an "unable" with a reason an admin
 * can act on, not a failed restart.  Each reason starts with a fixed code
 * word (disk:, dir:, exe:, exec:, tool:, net:).  Only a probe file is
 * written, and it is gone again before this returns.  The instance dir is the
 * cwd: instance_dir_enter() put us there. */
#ifndef ST_NOEXEC
#define ST_NOEXEC 8 /* Linux: glibc hides it without _GNU_SOURCE */
#endif

static bool preflight_tool(const char *name) {
  const char *path = getenv("PATH");
  char work[1024], full[1100];
  usnprintf(work, sizeof(work), "%s", path && path[0] ? path : "/usr/bin:/bin");
  char *save = NULL;
  for (char *d = strtok_r(work, ":", &save); d; d = strtok_r(NULL, ":", &save)) {
    usnprintf(full, sizeof(full), "%s/%s", d, name);
    if (access(full, X_OK) == 0) return true;
  }
  return false;
}

static bool preflight_dir_probe(char *reason, size_t reason_size, const char *dir) {
  const char *probe = ".upgrade.probe", *moved = ".upgrade.probe2";
  int fd = open(probe, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
  bool ok = fd >= 0 && write(fd, "x", 1) == 1 && fsync(fd) == 0;
  int err = errno;
  if (fd >= 0) close(fd);
  if (ok && rename(probe, moved) != 0) {
    ok = false;
    err = errno;
  }
  (void)unlink(probe);
  (void)unlink(moved);
  if (!ok)
    usnprintf(reason, reason_size, "dir: cannot write %.*s: %s", uprec(dir, 160), dir, strerror(err));
  return ok;
}

/* The binary must be ours, and not immutable: a hard link fails on that where
 * a rename could not be tried without moving it.  A filesystem with no hard
 * links at all still passes: it is a different errno. */
static bool preflight_exe(const char *exe, char *reason, size_t reason_size) {
  struct stat st;
  if (stat(exe, &st) != 0) {
    usnprintf(reason, reason_size, "exe: cannot read %.*s: %s", uprec(exe, 160), exe, strerror(errno));
    return false;
  }
  if (st.st_uid != geteuid()) {
    usnprintf(reason, reason_size, "exe: cannot replace %.*s: owned by another user", uprec(exe, 160), exe);
    return false;
  }
  const char *probe = ".upgrade.probe3";
  (void)unlink(probe);
  int rc = link(exe, probe);
  int err = errno;
  (void)unlink(probe);
  if (rc != 0 && (err == EPERM || err == EACCES)) {
    usnprintf(reason, reason_size, "exe: cannot replace %.*s: %s", uprec(exe, 160), exe, strerror(err));
    return false;
  }
  return true;
}

/* Everything the swap will write, plus a margin.  A manifest row without the
 * size column gets a fixed allowance; a source build always gets one on top,
 * for its objects. */
static unsigned long long sat_add_ull(unsigned long long a, unsigned long long b) {
  return a > ULLONG_MAX - b ? ULLONG_MAX : a + b;
}

static bool preflight_space(const char *dir, const char *exe, const char *cfg,
                            unsigned long long size,
                            bool is_bin, const char *variant, char *reason,
                            size_t reason_size) {
  struct statvfs sv;
  if (statvfs(".", &sv) != 0) return true; /* unknown: the stage will tell */
  if (sv.f_flag & ST_NOEXEC) {
    usnprintf(reason, reason_size, "exec: %.*s is mounted noexec", uprec(dir, 160), dir);
    return false;
  }
  if (sv.f_files > 0 && sv.f_favail < UPGRADE_MIN_INODES) {
    usnprintf(reason, reason_size, "disk: no free inodes in %.*s", uprec(dir, 160), dir);
    return false;
  }
  /* Saturating sums: a size column near ULLONG_MAX must read as "needs
   * more than there is", never wrap to a small number (Rust saturating_add). */
  unsigned long long need = size;
  if (!need) need = is_bin ? UPGRADE_SPACE_BIN_DEFAULT : 0;
  if (!is_bin)
    need = sat_add_ull(need, strcmp(variant, "rs") == 0 ? UPGRADE_SPACE_BUILD_RS : UPGRADE_SPACE_BUILD_C);
  struct stat st;
  if (stat(cfg, &st) == 0 && st.st_size > 0) need = sat_add_ull(need, (unsigned long long)st.st_size);
  if (stat(exe, &st) == 0 && st.st_size > 0) need = sat_add_ull(need, (unsigned long long)st.st_size);
  need = sat_add_ull(need, UPGRADE_SPACE_MARGIN);
  unsigned long long have = (unsigned long long)sv.f_bavail;
  unsigned long long frsize = (unsigned long long)sv.f_frsize;
  have = (frsize && have > ULLONG_MAX / frsize) ? ULLONG_MAX : have * frsize;
  if (have < need) {
    usnprintf(reason, reason_size, "disk: needs %llu MB in %.*s, has %llu MB",
             need / (1024 * 1024) + 1, uprec(dir, 160), dir, have / (1024 * 1024));
    return false;
  }
  return true;
}

/* HEAD on the artifact.  A server that does not do HEAD says nothing either
 * way, so it passes and the download decides. */
static bool preflight_artifact(const char *url, char *reason, size_t reason_size) {
  CURL *h = curl_easy_init();
  if (!h) return true;
  g_fetch_quick = UPGRADE_QUICK_TIMEOUT;
  curl_easy_setopt(h, CURLOPT_URL, url);
  curl_easy_setopt(h, CURLOPT_NOBODY, 1L);
  curl_easy_setopt(h, CURLOPT_USERAGENT, "ircbot-updater/1.0");
  curl_easy_setopt(h, CURLOPT_FOLLOWLOCATION, 1L);
  curl_easy_setopt(h, CURLOPT_SSL_VERIFYPEER, 1L);
  curl_easy_setopt(h, CURLOPT_SSL_VERIFYHOST, 2L);
  curl_easy_setopt(h, CURLOPT_FAILONERROR, 1L);
  UPDATER_SET_PROTOCOLS(h);
  (void)ca_curl_apply(h);
  updater_set_timeouts(h);
  g_fetch_quick = 0;
  CURLcode res = curl_easy_perform(h);
  long code = 0;
  curl_easy_getinfo(h, CURLINFO_RESPONSE_CODE, &code);
  curl_easy_cleanup(h);
  const char *slash = strrchr(url, '/');
  const char *name = slash ? slash + 1 : url;
  if (code >= 400) {
    if (code == 405 || code == 501) return true;
    usnprintf(reason, reason_size, "net: %ld from %.*s", code, uprec(name, 120), name);
    return false;
  }
  if (res != CURLE_OK) {
    usnprintf(reason, reason_size, "net: cannot reach %.*s: %s", uprec(name, 120), name, curl_easy_strerror(res));
    return false;
  }
  return true;
}

static bool preflight_host(const char *exe, const char *cfg, const char *url,
                           unsigned long long size, const char *kind,
                           const char *variant, char *reason, size_t reason_size) {
  char dir[512];
  if (!getcwd(dir, sizeof(dir))) usnprintf(dir, sizeof(dir), ".");
  bool is_bin = strcasecmp(kind, "bin") == 0;
  if (!preflight_space(dir, exe, cfg, size, is_bin, variant, reason, reason_size)) return false;
  if (!preflight_dir_probe(reason, reason_size, dir)) return false;
  if (!preflight_exe(exe, reason, reason_size)) return false;
  if (access("/bin/bash", X_OK) != 0) {
    usnprintf(reason, reason_size, "tool: /bin/bash not found");
    return false;
  }
  if (!preflight_tool("tar")) {
    usnprintf(reason, reason_size, "tool: tar not found");
    return false;
  }
  return preflight_artifact(url, reason, reason_size);
}

bool updater_hub_prepare_check(bot_state_t *state, const char *target_ver,
                               const char *variant, const char *min_from,
                               char *reason, size_t reason_size) {
  reason[0] = '\0';
  const char *want_variant = (variant && variant[0]) ? variant
                                                     : updater_host_variant();
  if (!hub_local_check(state, target_ver, want_variant, min_from, reason,
                       reason_size) ||
      !hub_set_tree(want_variant, reason, reason_size))
    return false;
  const char *verr = NULL;
  g_fetch_quick = UPGRADE_QUICK_TIMEOUT;
  char *manifest = fetch_verified_manifest(&verr);
  g_fetch_quick = 0;
  if (!manifest) {
    usnprintf(reason, reason_size, "%s", verr ? verr : "manifest fetch failed");
    return false;
  }
  manifest_row_t row;
  memset(&row, 0, sizeof(row));
  g_select_variant = want_variant;
  bool picked = manifest_select(manifest, target_ver, &row, reason, reason_size);
  free(manifest);
  if (!picked) {
    /* Can't run this build here — would the other one?  Say so, never
     * switch: which build a node runs is the admin's call. */
    const char *other = strcmp(want_variant, "c") == 0 ? "rs" : "c";
    char why_other[320] = "";
    if (strncmp(reason, "this CPU lacks ", 15) == 0 &&
        hub_set_tree(other, why_other, sizeof(why_other))) {
      g_fetch_quick = UPGRADE_QUICK_TIMEOUT;
      char *om = fetch_verified_manifest(&verr);
      g_fetch_quick = 0;
      if (om) {
        manifest_row_t orow;
        memset(&orow, 0, sizeof(orow));
        g_select_variant = other;
        bool fits = manifest_select(om, target_ver, &orow, why_other,
                                    sizeof(why_other));
        free(om);
        if (fits) {
          size_t rl = strlen(reason);
          usnprintf(reason + rl, reason_size - rl,
                   " — the %s build fits: select this node with =%s", other,
                   other);
        }
      }
      hub_set_tree(want_variant, why_other, sizeof(why_other));
    }
    g_select_variant = NULL;
    return false;
  }
  g_select_variant = NULL;
  const char *slash = strrchr(row.url, '/');
  if (strncmp(slash ? slash + 1 : row.url, "ircbot-", 7) != 0) {
    usnprintf(reason, reason_size, "manifest artifact " UPD_MARK_PRODUCT);
    return false;
  }
  return preflight_host(state->executable_path, CONFIG_FILE, row.url, row.size,
                        row.kind, want_variant, reason, reason_size);
}

/* Run argv[0] with argv, stdout+stderr captured into `out` (first line
 * kept), killed after `timeout_s`.  Returns its exit status, or -1 when it
 * could not run or timed out.  No shell: every argument is passed as-is. */
/* The process group of the command run_bounded runs now: in the stage child,
 * the build (make or cargo and every compiler under it).  stage_term takes it
 * down when the stage is stopped. */
static volatile sig_atomic_t g_build_pgid = 0;

/* A bare command name (make, cargo) is looked up on PATH, as the Rust port's
 * Command does; a path runs as given.  Done by the caller before the fork: the
 * child of a process that has resolver threads may only do async-signal-safe
 * work until it execs, and execvp is not on that list.  Not found: the name
 * itself, which then fails in execv as execvp would. */
static void run_path(const char *name, char *out, size_t cap) {
  snprintf(out, cap, "%s", name);
  if (strchr(name, '/')) return;
  const char *path = getenv("PATH");
  if (!path || !*path) path = "/usr/local/bin:/usr/bin:/bin";
  while (*path) {
    size_t n = strcspn(path, ":");
    char cand[PATH_MAX];
    int w = snprintf(cand, sizeof(cand), "%.*s%s%s", (int)n, path, n ? "/" : "./", name);
    struct stat st;
    if (w > 0 && (size_t)w < sizeof(cand) && access(cand, X_OK) == 0 && stat(cand, &st) == 0 &&
        S_ISREG(st.st_mode)) {
      snprintf(out, cap, "%s", cand);
      return;
    }
    path += n + (path[n] == ':' ? 1 : 0);
  }
}

static int run_bounded(const char *const argv[], int timeout_s, char *out,
                       size_t out_size) {
  if (out && out_size) out[0] = '\0';
  char exe_path[PATH_MAX];
  run_path(argv[0], exe_path, sizeof(exe_path));
  int pipefd[2];
  if (pipe(pipefd) != 0) return -1;
  pid_t pid = fork();
  if (pid < 0) {
    close(pipefd[0]);
    close(pipefd[1]);
    return -1;
  }
  if (pid == 0) {
    (void)setpgid(0, 0); /* its own group: a timeout kills what it started too */
    dup2(pipefd[1], STDOUT_FILENO);
    dup2(pipefd[1], STDERR_FILENO);
    int devnull = open("/dev/null", O_RDONLY);
    if (devnull >= 0) dup2(devnull, STDIN_FILENO);
    /* Nothing of this process leaks into the child: not the IRC socket, not
     * the hub link, not the PID lock. */
    close_from_3();
    /* execv() takes char *const[] for historical reasons only: POSIX never
     * writes through it, so the union passes the const array unchanged. */
    union { const char *const *ro; char *const *rw; } av = { .ro = argv };
    /* argv[0] was resolved before the fork (see run_path): only execv, which is
     * async-signal-safe, runs here. */
    execv(exe_path, av.rw);
    _exit(127);
  }
  (void)setpgid(pid, pid);
  g_build_pgid = (sig_atomic_t)pid;
  close(pipefd[1]);
  fcntl(pipefd[0], F_SETFL, fcntl(pipefd[0], F_GETFL) | O_NONBLOCK);
  size_t got = 0;
  int status = 0;
  bool done = false;
  /* Short sleeps first: most commands (an rm, a tar of a small archive) end in
   * a few ms, and this can run on the event loop.  Then 100 ms steps. */
  long nap_ms = 1;
  for (long waited_ms = 0; waited_ms < (long)timeout_s * 1000; waited_ms += nap_ms,
            nap_ms = nap_ms < 100 ? (nap_ms * 2 > 100 ? 100 : nap_ms * 2) : 100) {
    char buf[256];
    ssize_t n;
    while ((n = read(pipefd[0], buf, sizeof(buf))) > 0) {
      if (out && got + 1 < out_size) {
        size_t take = (size_t)n < out_size - 1 - got ? (size_t)n : out_size - 1 - got;
        memcpy(out + got, buf, take);
        got += take;
        out[got] = '\0';
      }
    }
    stage_build_tick();
    if (waitpid(pid, &status, WNOHANG) == pid) {
      done = true;
      break;
    }
    struct timespec tick = {0, nap_ms * 1000 * 1000};
    nanosleep(&tick, NULL);
  }
  if (!done) {
    if (kill(-pid, SIGKILL) != 0) kill(pid, SIGKILL);
    waitpid(pid, &status, 0);
  }
  g_build_pgid = 0;
  close(pipefd[0]);
  if (out) out[strcspn(out, "\r\n")] = '\0';
  if (!done) return -1;
  return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

/* Unpack `archive` into a scratch directory and run the binary in it with
 * -selftest, from this directory (so it reads this config and pass file).
 * Nothing live is touched either way; the scratch directory is removed. */
static bool staged_selftest(const char *archive, char *err, size_t err_size) {
  static const char *dir = "./ircbot_selftest_tmp";
  const char *rm[] = {"/bin/rm", "-rf", dir, NULL};
  run_bounded(rm, 30, NULL, 0);
  if (mkdir(dir, 0700) != 0) {
    usnprintf(err, err_size, "could not stage the new build for its selftest");
    return false;
  }
  char out[256];
  const char *tar[] = {"/bin/tar", "-xzf", archive, "--strip-components=1",
                       "-C", dir, NULL};
  if (access("/bin/tar", X_OK) != 0) tar[0] = "/usr/bin/tar";
  if (run_bounded(tar, 60, out, sizeof(out)) != 0) {
    run_bounded(rm, 30, NULL, 0);
    usnprintf(err, err_size, "could not unpack the new build for its selftest");
    return false;
  }
  char bin[64];
  usnprintf(bin, sizeof(bin), "%s/ircbot", dir);
  const char *st[] = {bin, "-selftest", NULL};
  int rc = run_bounded(st, UPGRADE_SELFTEST_SECS, out, sizeof(out));
  run_bounded(rm, 30, NULL, 0);
  if (rc != 0) {
    if (out[0])
      usnprintf(err, err_size, "new build failed its selftest: %.*s", uprec(out, 160), out);
    else if (rc < 0)
      usnprintf(err, err_size, "new build failed its selftest: timed out after %d s",
               UPGRADE_SELFTEST_SECS);
    else
      usnprintf(err, err_size, "new build failed its selftest: exited with %d", rc);
    return false;
  }
  return true;
}

/* ---- Staging -------------------------------------------------------------
 * Get the new build ready and proven while the old one keeps running.  A child
 * does the work under STAGE_DIR and writes one status line after each phase; the
 * event loop reads it and tells the hub.  COMMIT then only swaps a file.  Nothing
 * here touches <exe>, and everything here is gone again if no COMMIT comes. */
#define STAGE_DIR ".upgrade.stage"

static pid_t g_stage_pid = 0;
static char g_stage_id[64] = "", g_stage_ver[64] = "";
static char g_stage_phase[16] = "", g_stage_code[16] = "", g_stage_note[192] = "";
static time_t g_stage_started = 0, g_stage_said = 0, g_stage_done = 0;
static bool g_stage_ready = false;

#define STAGE_ASIDE STAGE_DIR ".old."

/* Remove `dir` without waiting for it: a grandchild runs the rm, so init reaps
 * it and the event loop does not sit through a cargo target/ tree.  If that
 * cannot start, the old bounded wait. */
static void stage_rm_detached(const char *dir) {
  pid_t c = fork();
  if (c == 0) {
    pid_t g = fork();
    if (g == 0) {
      close_from_3();
      execl("/bin/rm", "rm", "-rf", dir, (char *)NULL);
      _exit(127);
    }
    _exit(g > 0 ? 0 : 1);
  }
  int st = 0;
  if (c > 0 && waitpid(c, &st, 0) == c && WIFEXITED(st) && WEXITSTATUS(st) == 0) return;
  const char *rm[] = {"/bin/rm", "-rf", dir, NULL};
  run_bounded(rm, 30, NULL, 0);
}

/* The stage directory goes at once: renamed aside (so a new stage can start in
 * a clean one straight away, and nothing still writing lands in it), then
 * removed in the background. */
static void stage_rm(void) {
  if (access(STAGE_DIR, F_OK) != 0) return;
  static unsigned n = 0;
  char aside[96];
  usnprintf(aside, sizeof(aside), STAGE_ASIDE "%ld.%u", (long)getpid(), ++n);
  if (rename(STAGE_DIR, aside) == 0) {
    stage_rm_detached(aside);
    return;
  }
  const char *rm[] = {"/bin/rm", "-rf", STAGE_DIR, NULL};
  run_bounded(rm, 30, NULL, 0);
}

/* In the child: one line, atomically, for the parent to read. */
static void stage_say(const char *phase, const char *code, const char *note) {
  char clean[192];
  usnprintf(clean, sizeof(clean), "%s", note ? note : "");
  for (char *c = clean; *c; c++)
    if (*c == '|' || *c == '\r' || *c == '\n') *c = ' ';
  FILE *f = fopen(STAGE_DIR "/status.tmp", "w");
  if (!f) return;
  fprintf(f, "%s|%s|%s\n", phase, code ? code : "", clean);
  if (fclose(f) == 0) (void)rename(STAGE_DIR "/status.tmp", STAGE_DIR "/status");
}

/* Files make has compiled so far: a top-level .c with its object in place. */
static void stage_count_c(const char *dir, int *total, int *done) {
  static const char *const where[] = {"", "build/", "build/obj/", "obj/"};
  DIR *d = opendir(dir);
  if (!d) return;
  struct dirent *e;
  while ((e = readdir(d)) != NULL) {
    size_t n = strlen(e->d_name);
    if (n < 3 || n > 200 || strcmp(e->d_name + n - 2, ".c") != 0) continue;
    (*total)++;
    for (size_t i = 0; i < sizeof(where) / sizeof(where[0]); i++) {
      char obj[512];
      usnprintf(obj, sizeof(obj), "%s/%s%.*s.o", dir, where[i], (int)(n - 2), e->d_name);
      if (access(obj, F_OK) == 0) {
        (*done)++;
        break;
      }
    }
  }
  closedir(d);
}

/* Crates cargo has got to, against the packages its lock file names. */
static void stage_count_crates(const char *dir, int *total, int *done) {
  char path[512], line[64];
  usnprintf(path, sizeof(path), "%s/Cargo.lock", dir);
  FILE *f = fopen(path, "r");
  if (!f) return;
  while (fgets(line, sizeof(line), f))
    if (strncmp(line, "[[package]]", 11) == 0) (*total)++;
  fclose(f);
  usnprintf(path, sizeof(path), "%s/target/release/.fingerprint", dir);
  DIR *d = opendir(path);
  if (!d) return;
  struct dirent *e;
  while ((e = readdir(d)) != NULL)
    if (e->d_name[0] != '.') (*done)++;
  closedir(d);
}

/* From run_bounded's loop: at most one look every 5 s, and a word only on a change. */
static void stage_build_tick(void) {
  static char last[64] = "";
  if (!g_stage_build) return;
  time_t t = time(NULL);
  if (t - g_build_said < 5) return;
  g_build_said = t;
  char path[512], note[64];
  int total = 0, done = 0;
  usnprintf(path, sizeof(path), "%s/Cargo.toml", g_stage_build);
  bool crates = access(path, R_OK) == 0;
  if (crates) stage_count_crates(g_stage_build, &total, &done);
  else stage_count_c(g_stage_build, &total, &done);
  if (total <= 0) return;
  if (done > total) done = total;
  int pct = done * 100 / total;
  if (pct > 99) pct = 99;
  usnprintf(note, sizeof(note), "%s%d%% %d of %d %s", crates ? "~" : "", pct, done, total,
           crates ? "crates" : "files");
  if (strcmp(note, last) == 0) return;
  usnprintf(last, sizeof(last), "%s", note);
  stage_say("building", "src", note);
}

static void stage_fail(const char *code, const char *note) {
  stage_say("failed", code, note);
  _exit(1);
}

/* The whole job, in the child. */
/* CL-04: the staged build reaches the disk before it counts as staged, so a
 * power loss after the swap cannot leave an empty or partial binary. */
static bool stage_fsync_file(const char *path) {
  int fd = open(path, O_RDONLY | O_CLOEXEC);
  if (fd < 0) return false;
  bool ok = fsync(fd) == 0;
  return close(fd) == 0 && ok;
}

/* One candidate, in the stage child: fetch, verify, unpack, build (source),
 * -selftest, and keep it as STAGE_DIR/new.  False with *code / why on any
 * failure, after removing what it laid down, so the next candidate starts
 * clean.  As irchub. */
static bool stage_one(const manifest_row_t *row, const char **code, char *why, size_t why_size) {
  bool is_bin = strcasecmp(row->kind, "bin") == 0;
  const char *archive = STAGE_DIR "/archive.tar.gz";
  const char *bdir = STAGE_DIR "/build";
  const char *rmb[] = {"/bin/rm", "-rf", bdir, archive, NULL};
  run_bounded(rmb, 60, NULL, 0);
#define STAGE_NO(c, ...)                         \
  do {                                           \
    *code = (c);                                 \
    usnprintf(why, why_size, __VA_ARGS__);        \
    run_bounded(rmb, 60, NULL, 0);               \
    return false;                                \
  } while (0)
  g_stage_fetching = true;
  bool fetched = download_file(row->url, archive);
  g_stage_fetching = false;
  if (!fetched) STAGE_NO("net", "artifact download failed");
  stage_say("verifying", is_bin ? "bin" : "src", "");
  if (!verify_sha256(archive, row->hash)) STAGE_NO("hash", "artifact " UPD_MARK_SHA);
  if (mkdir(bdir, 0700) != 0) STAGE_NO("dir", "could not make the build directory");
  char out[256] = "";
  const char *tar[] = {"/bin/tar", "-xzf", archive, "--strip-components=1", "-C", bdir, NULL};
  if (access("/bin/tar", X_OK) != 0) tar[0] = "/usr/bin/tar";
  if (run_bounded(tar, 120, out, sizeof(out)) != 0)
    STAGE_NO("archive", "could not unpack the artifact");
  char bin[256];
  usnprintf(bin, sizeof(bin), "%s/ircbot", bdir);
  if (!is_bin) {
    stage_say("building", "src", "");
    g_stage_build = bdir;
    char cargo[256];
    usnprintf(cargo, sizeof(cargo), "%s/Cargo.toml", bdir);
    int rc;
    if (access(cargo, R_OK) == 0) {
      const char *cb[] = {"cargo", "build", "--release", "--manifest-path", cargo, NULL};
      rc = run_bounded(cb, UPGRADE_BUILD_SECS - 60, out, sizeof(out));
      usnprintf(bin, sizeof(bin), "%s/target/release/ircbot", bdir);
    } else {
      const char *mk[] = {"make", "-C", bdir, NULL};
      rc = run_bounded(mk, UPGRADE_BUILD_SECS - 60, out, sizeof(out));
    }
    g_stage_build = NULL;
    if (rc < 0) STAGE_NO("build", "the build ran past its limit");
    if (rc != 0 || access(bin, F_OK) != 0) STAGE_NO("build", "the build failed: %.*s", uprec(out, 200), out);
  }
  if (access(bin, F_OK) != 0) STAGE_NO("archive", "the artifact holds no ircbot binary");
  (void)chmod(bin, 0700);
  stage_say("testing", is_bin ? "bin" : "src", "");
  const char *st[] = {bin, "-selftest", NULL};
  int rc = run_bounded(st, UPGRADE_SELFTEST_SECS, out, sizeof(out));
  if (rc != 0)
    STAGE_NO("selftest", "new build failed its selftest: %.*s",
             uprec(out[0] ? out : (rc < 0 ? "timed out" : "it exited with an error"), 200), out[0] ? out : (rc < 0 ? "timed out" : "it exited with an error"));
  if (!stage_fsync_file(bin)) STAGE_NO("dir", "could not sync the staged build");
  if (rename(bin, STAGE_DIR "/new") != 0) STAGE_NO("dir", "could not keep the staged build");
  (void)fsync_parent(STAGE_DIR "/new");
#undef STAGE_NO
  run_bounded(rmb, 60, NULL, 0);
  return true;
}

/* The whole job, in the child: every candidate in turn (gnu, static, src —
 * irchub plan docs/plans/2026-11-20_artifact_choice_plan.md §2) until one
 * builds and passes its -selftest here. */
static void stage_child(const char *ver, const char *variant, const char *exe) {
  (void)exe;
  char why[320] = "";
  /* A run names no variant unless the admin chose one: this host's own, as at PREPARE. */
  if (!variant || !variant[0]) variant = updater_host_variant();
  stage_say("fetching", "", "");
  if (!hub_set_tree(variant, why, sizeof(why))) stage_fail("net", why);
  const char *verr = NULL;
  char *manifest = fetch_verified_manifest(&verr);
  if (!manifest) {
    const char *t = verr ? verr : "manifest fetch failed";
    stage_fail(strstr(t, "signature") ? "sig" : "net", t);
  }
  manifest_row_t rows[MANIFEST_CANDIDATES_MAX];
  g_select_variant = variant;
  int n = manifest_candidates(manifest, ver, rows, MANIFEST_CANDIDATES_MAX, why, sizeof(why));
  free(manifest);
  if (n <= 0) stage_fail("build", why[0] ? why : "no usable artifact");
  const char *code = "build";
  /* What failed before the build that is staged: the "staged" note carries
   * it ("static; the gnu build: <why>"), since the "trying" notes in between
   * can be overwritten before the daemon reads them. */
  char fell[192] = "";
  for (int i = 0; i < n; i++) {
    if (stage_one(&rows[i], &code, why, sizeof(why))) {
      char note[sizeof(fell) + 8];
      usnprintf(note, sizeof(note), "%s%s", row_label(&rows[i]), fell);
      stage_say("staged", strcasecmp(rows[i].kind, "bin") == 0 ? "bin" : "src", note);
      _exit(0);
    }
    if (i + 1 < n) {
      char note[400];
      usnprintf(note, sizeof(note), "the %s build: %.*s; trying the %s build", row_label(&rows[i]),
               uprec(why, 300), why, row_label(&rows[i + 1]));
      stage_say("fetching", "", note);
      size_t used = strlen(fell);
      if (used + 1 < sizeof(fell))
        usnprintf(fell + used, sizeof(fell) - used, "; the %s build: %.*s", row_label(&rows[i]), uprec(why, 120), why);
    }
  }
  stage_fail(code, why);
}

/* The stage child's SIGTERM (a stop, or the daemon's death): the build's group
 * goes first, then the child.  Only async-signal-safe calls. */
static void stage_term(int sig) {
  (void)sig;
  pid_t g = (pid_t)g_build_pgid;
  if (g > 0) kill(-g, SIGKILL);
  _exit(1);
}

/* Stop a stage child and its build: SIGTERM lets it take the build down with
 * it (stage_term); what is still there after a second is killed outright. */
static void stage_stop(pid_t pid) {
  if (kill(-pid, SIGTERM) != 0) kill(pid, SIGTERM);
  for (int i = 0; i < 20; i++) {
    if (waitpid(pid, NULL, WNOHANG) != 0) return;
    struct timespec t = {0, 50 * 1000 * 1000};
    nanosleep(&t, NULL);
  }
  if (kill(-pid, SIGKILL) != 0) kill(pid, SIGKILL);
  (void)waitpid(pid, NULL, 0);
}

/* A hub's STAGE.  Starting again for the same run and version is a no-op, so a repeat costs
 * nothing; a changed version restarts the stage. */
void updater_stage_start(const char *exe, const char *id, const char *ver, const char *variant) {
  if (g_stage_id[0] && strcmp(g_stage_id, id) == 0 && strcmp(g_stage_ver, ver) == 0 &&
      (g_stage_pid > 0 || (g_stage_ready && access(STAGE_DIR "/new", X_OK) == 0)))
    return; /* a ready stage whose files are gone is restarted below */
  updater_stage_clear();
  stage_rm();
  usnprintf(g_stage_id, sizeof(g_stage_id), "%s", id);
  usnprintf(g_stage_ver, sizeof(g_stage_ver), "%s", ver);
  usnprintf(g_stage_phase, sizeof(g_stage_phase), "fetching");
  g_stage_code[0] = g_stage_note[0] = '\0';
  g_stage_started = time(NULL);
  g_stage_said = 0;
  if (mkdir(STAGE_DIR, 0700) != 0) {
    usnprintf(g_stage_phase, sizeof(g_stage_phase), "failed");
    usnprintf(g_stage_code, sizeof(g_stage_code), "dir");
    usnprintf(g_stage_note, sizeof(g_stage_note), "could not make %s", STAGE_DIR);
    return;
  }
  pid_t parent = getpid();
  pid_t pid = fork();
  if (pid == 0) {
    /* A group of its own, and its own SIGTERM: the daemon's handler only sets
     * a flag nothing here reads, so without this the death signal and a stop
     * would be swallowed and the build would run on. */
    (void)setpgid(0, 0);
    signal(SIGTERM, stage_term);
    signal(SIGINT, stage_term);
    close_from_3();
    /* It goes when the daemon goes: a stage belongs to one process. */
    (void)prctl(PR_SET_PDEATHSIG, SIGTERM);
    if (getppid() != parent) _exit(1); /* the daemon went before prctl */
    /* A fresh process for the stage: none of the daemon's memory (keys, the
     * config password), threads or library locks come along.  The running
     * build, not whatever is on disk at exe now; the group, the death signal,
     * the closed fds and the working directory carry over the exec. */
    const char *v = variant ? variant : "";
    const char *a0 = exe && exe[0] ? exe : "ircbot";
    execl("/proc/self/exe", a0, "-stage", ver, v, (char *)NULL);
    if (exe && exe[0]) execl(exe, a0, "-stage", ver, v, (char *)NULL);
    stage_say("failed", "exec", "could not start the stage");
    _exit(1);
  }
  if (pid < 0) {
    usnprintf(g_stage_phase, sizeof(g_stage_phase), "failed");
    usnprintf(g_stage_code, sizeof(g_stage_code), "fork");
    usnprintf(g_stage_note, sizeof(g_stage_note), "could not start the stage");
    return;
  }
  (void)setpgid(pid, pid);
  g_stage_pid = pid;
}

void updater_stage_clear(void) {
  if (g_stage_pid > 0) {
    stage_stop(g_stage_pid);
    g_stage_pid = 0;
  }
  if (g_stage_id[0]) stage_rm();
  g_stage_id[0] = g_stage_phase[0] = '\0';
  g_stage_ready = false;
}

/* True when the hub should hear: "phase|code|note" in out, with the run's id. */
bool updater_stage_tick(char *id, size_t id_size, char *out, size_t out_size) {
  if (!g_stage_id[0]) return false;
  time_t now = time(NULL);
  bool changed = false;
  if (g_stage_pid > 0) {
    /* Reap first: once the child is gone its status file is final, so a
     * stage that says "staged" and exits between the two is not lost. */
    int st = 0;
    pid_t r = waitpid(g_stage_pid, &st, WNOHANG);
    char line[256];
    FILE *f = fopen(STAGE_DIR "/status", "r");
    if (f) {
      if (fgets(line, sizeof(line), f)) {
        line[strcspn(line, "\r\n")] = '\0';
        char *c1 = strchr(line, '|');
        char *c2 = c1 ? strchr(c1 + 1, '|') : NULL;
        if (c1 && c2) {
          *c1 = *c2 = '\0';
          if (strcmp(g_stage_phase, line) != 0) changed = true;
          usnprintf(g_stage_phase, sizeof(g_stage_phase), "%.*s", uprec(line, 15), line);
          usnprintf(g_stage_code, sizeof(g_stage_code), "%.*s", uprec(c1 + 1, 15), c1 + 1);
          usnprintf(g_stage_note, sizeof(g_stage_note), "%.*s", uprec(c2 + 1, 191), c2 + 1);
        }
      }
      fclose(f);
    }
    if (r != 0) {
      g_stage_pid = 0;
      if (strcmp(g_stage_phase, "staged") == 0 && access(STAGE_DIR "/new", X_OK) == 0) {
        g_stage_ready = true;
        g_stage_done = now;
      } else if (strcmp(g_stage_phase, "failed") != 0) {
        usnprintf(g_stage_phase, sizeof(g_stage_phase), "failed");
        usnprintf(g_stage_code, sizeof(g_stage_code), "stopped");
        usnprintf(g_stage_note, sizeof(g_stage_note), "the stage stopped before it finished");
      }
      changed = true;
    } else if (now - g_stage_started > UPGRADE_BUILD_SECS) {
      stage_stop(g_stage_pid);
      g_stage_pid = 0;
      usnprintf(g_stage_phase, sizeof(g_stage_phase), "failed");
      usnprintf(g_stage_code, sizeof(g_stage_code), "limit");
      usnprintf(g_stage_note, sizeof(g_stage_note), "the stage ran past its limit");
      changed = true;
    }
  }
  /* A failed stage holds nothing worth keeping, and the run may not come back to say so. */
  if (changed && g_stage_pid <= 0 && strcmp(g_stage_phase, "failed") == 0) stage_rm();
  if (g_stage_ready && now - g_stage_done > UPGRADE_STAGE_KEEP) {
    updater_stage_clear();
    return false;
  }
  /* A beat while it works: silence is how the driver tells a stage has died. */
  if (!changed && (g_stage_pid <= 0 || now - g_stage_said < UPGRADE_STAGE_BEAT)) {
    if (g_stage_said) return false;
  }
  g_stage_said = now;
  usnprintf(id, id_size, "%s", g_stage_id);
  usnprintf(out, out_size, "%s|%s|%s", g_stage_phase, g_stage_code, g_stage_note);
  return true;
}

/* -stage <ver> <variant>: the stage body in a process of its own, exec'd by
 * updater_stage_start's child.  It runs in the instance directory the
 * daemon left it in, before any config, password or pid lock is touched, and
 * only into the empty stage directory that daemon has just made: a hand-run
 * -stage, or one beside a live stage, is refused. */
int updater_stage_main(const char *ver, const char *variant) {
  struct stat sb;
  if (!ver || !ver[0] || strlen(ver) >= sizeof(g_stage_ver) || !variant ||
      lstat(STAGE_DIR, &sb) != 0 || !S_ISDIR(sb.st_mode) || sb.st_uid != getuid() ||
      access(STAGE_DIR "/status", F_OK) == 0) {
    fprintf(stderr, "-stage is the updater's own: a daemon runs it for its stage\n");
    return 1;
  }
  signal(SIGTERM, stage_term);
  signal(SIGINT, stage_term);
  stage_child(ver, variant, NULL);
  return 1; /* stage_child ends in _exit */
}

/* The last report could not be sent (link unavailable or send rejected);
 * say the current state again on the next tick. */
void updater_stage_unsaid(void) { g_stage_said = 0; }

/* A stage belongs to one process: whatever a dead one left is rubbish. */
void updater_stage_boot_clean(void) {
  stage_rm();
  /* and what an earlier process had set aside but not finished removing */
  DIR *d = opendir(".");
  if (!d) return;
  struct dirent *e;
  while ((e = readdir(d)) != NULL)
    if (strncmp(e->d_name, STAGE_ASIDE, sizeof(STAGE_ASIDE) - 1) == 0) stage_rm_detached(e->d_name);
  closedir(d);
}

/* ---- Upgrade tidy (2.5.6, irchub hub_update_tidy_tick) -----------------
 * <exe>.prev and .ircbot.cnf.prev (abort / failback) and any set-aside stage
 * go UPGRADE_TIDY_SECS after the newest of them, once no upgrade runs here.
 * The files' own times are the clock. */
static time_t tidy_newest(const char *exe, char *prev_exe, size_t pe, char *prev_cfg, size_t pc) {
  time_t t = 0;
  struct stat sb;
  usnprintf(prev_exe, pe, "%s%s", exe ? exe : "", UPGRADE_PREV_SUFFIX);
  usnprintf(prev_cfg, pc, "%s%s", CONFIG_FILE, UPGRADE_PREV_SUFFIX);
  if (exe && exe[0] && lstat(prev_exe, &sb) == 0 && sb.st_mtime > t) t = sb.st_mtime;
  if (lstat(prev_cfg, &sb) == 0 && sb.st_mtime > t) t = sb.st_mtime;
  /* the build a failback took out (the script's mv "$EXE" "$EXE.failed") */
  char failed[PATH_MAX + 8];
  usnprintf(failed, sizeof(failed), "%s.failed", exe ? exe : "");
  if (exe && exe[0] && lstat(failed, &sb) == 0 && sb.st_mtime > t) t = sb.st_mtime;
  DIR *d = opendir(".");
  if (d) {
    struct dirent *e;
    while ((e = readdir(d)) != NULL)
      if (strncmp(e->d_name, STAGE_ASIDE, sizeof(STAGE_ASIDE) - 1) == 0 &&
          lstat(e->d_name, &sb) == 0 && sb.st_ctime > t) /* rename sets ctime */
        t = sb.st_ctime;
    closedir(d);
  }
  return t;
}

/* Removes one kept file: true when it was removed, false when it was not there; any other
 * failure is logged and counted in *errs. */
static bool tidy_remove(const char *path, int *errs, const bot_state_t *state) {
  if (remove(path) == 0) return true;
  if (errno == ENOENT) return false;
  (*errs)++;
  log_message(L_INFO, state, "[UPGRADE] Could not remove %s: %s\n", path, strerror(errno));
  return false;
}

/* Once a minute from the main loop.  True when it removed something. */
static time_t g_tidy_next = 0;
bool updater_tidy_tick(const bot_state_t *state, const char *exe) {
  time_t now = time(NULL);
  if (now < g_tidy_next) return false;
  g_tidy_next = now + 60;
  if (g_stage_pid > 0 || access(UPGRADE_MARKER_FILE, F_OK) == 0 || updater_install_in_progress())
    return false;
  char pe[PATH_MAX + 8], pc[PATH_MAX];
  time_t t = tidy_newest(exe, pe, sizeof(pe), pc, sizeof(pc));
  if (!t || now < t + UPGRADE_TIDY_SECS) return false;
  bool had_exe = false, had_cfg = false, had_failed = false;
  int errs = 0;
  if (exe && exe[0]) had_exe = tidy_remove(pe, &errs, state);
  had_cfg = tidy_remove(pc, &errs, state);
  char failed[PATH_MAX + 8];
  usnprintf(failed, sizeof(failed), "%s.failed", exe ? exe : "");
  if (exe && exe[0]) had_failed = tidy_remove(failed, &errs, state);
  int stages = 0;
  DIR *d = opendir(".");
  if (d) {
    struct dirent *e;
    while ((e = readdir(d)) != NULL)
      if (strncmp(e->d_name, STAGE_ASIDE, sizeof(STAGE_ASIDE) - 1) == 0) {
        stage_rm_detached(e->d_name);
        stages++;
      }
    closedir(d);
  }
  if (errs > 0) g_tidy_next = now + 3600; /* a file that will not go: look again in an hour */
  if (!(had_exe || had_cfg || had_failed || stages > 0)) return false;
  log_message(L_INFO, state, "[UPGRADE] Removed what the last upgrade kept for rollback "
              "(previous build: %s, previous config: %s, failed build: %s, set-aside stages scheduled: %d) "
              "after %d days\n", had_exe ? "yes" : "no", had_cfg ? "yes" : "no",
              had_failed ? "yes" : "no", stages, UPGRADE_TIDY_SECS / 86400);
  return true;
}

/* The staged build for this run, ready to swap in. */
static bool stage_ready_for(const char *id, const char *ver) {
  return g_stage_ready && strcmp(g_stage_id, id) == 0 && strcmp(g_stage_ver, ver) == 0 &&
         access(STAGE_DIR "/new", X_OK) == 0;
}

/* Where the stage of this run stands (review UT-4): 1 staged and ready, 0
 * still working, -1 failed or gone, with its code and note. */
int updater_stage_state(const char *id, const char *ver, char *code, size_t code_size, char *note,
                        size_t note_size) {
  usnprintf(code, code_size, "%s", "");
  usnprintf(note, note_size, "%s", "");
  if (stage_ready_for(id, ver)) return 1;
  if (!g_stage_id[0] || strcmp(g_stage_id, id) != 0 || strcmp(g_stage_ver, ver) != 0) {
    usnprintf(code, code_size, "%s", "stopped");
    usnprintf(note, note_size, "%s", "the stage for this commit is gone");
    return -1;
  }
  if (g_stage_pid > 0) return 0;
  usnprintf(code, code_size, "%s", g_stage_code[0] ? g_stage_code : "stopped");
  usnprintf(note, note_size, "%s", g_stage_note[0] ? g_stage_note : "the stage stopped before it finished");
  return -1;
}

/* Write the upgrade script for a hub-driven commit.  `kind` decides the
 * middle of it: a prebuilt binary is unpacked and moved into place, a source
 * tarball is compiled first.  Either way the previous binary stays at
 * <exe>.prev — the hub, not the script, decides whether to keep it. */
/* Lay the script down and put it in cron, before anything changes.  A host with
 * no usable cron still has the upgrade script's own loop: it loses only the
 * reboot cover, and says so. */
static bool failback_stage(const char *exe, const char *id, bool is_bin,
                           const char *cfg, const char *pidf, const char *script,
                           const char *note) {
  FILE *f;
  /* The state first: a tick that finds none takes the script away again, and
   * the previous upgrade's loop may still tick.  Its script, finding this
   * upgrade's state, leaves it be.  exec keeps this pid, so it already names
   * the upgrade script. */
  remove(FAILBACK_CONFIRM);
  f = fopen(FAILBACK_STATE ".tmp", "w");
  if (!f) return false;
  fprintf(f, "%s|installing|%lld|%d|\n", id, (long long)time(NULL), (int)getpid());
  bool synced = fflush(f) == 0 && fsync(fileno(f)) == 0;
  if (fclose(f) != 0 || !synced || rename(FAILBACK_STATE ".tmp", FAILBACK_STATE) != 0) {
    remove(FAILBACK_STATE ".tmp");
    return false;
  }
  /* Then the script, whole or not at all: a tick never runs a half-written one. */
  if (!failback_write(FAILBACK_FILE ".tmp", exe, id, is_bin, cfg, pidf, script, note,
                      FAILBACK_FILE) ||
      rename(FAILBACK_FILE ".tmp", FAILBACK_FILE) != 0) {
    remove(FAILBACK_FILE ".tmp");
    remove(FAILBACK_STATE);
    return false;
  }
  /* Last of the commit's files (marker, upgrade.sh, .prev copies, state,
   * script): one sync of the instance directory makes their names durable. */
  (void)fsync_parent(FAILBACK_FILE);
  return true;
}

/* The script removes upgrade.sh only while it is still its own: a later
 * upgrade may already have written its script there, and the bot is about to
 * exec it (nightly 2026-11-06: the earlier script, still waiting on its loop,
 * deleted the next one and that bot's exec failed).  OLD_PID tells them apart:
 * the earlier script is alive while the next is written, so the pids differ. */
#define SELF_RM "grep -qx \"OLD_PID=$OLD_PID\" ./upgrade.sh 2>/dev/null && rm -f ./upgrade.sh"

static bool write_hub_upgrade_script(const bot_state_t *state, const char *kind,
                                     const char *archive) {
  /* 0700 at creation: no umask-dependent window on a script we are about to
   * exec (same reasoning as the standalone path). */
  /* Written beside and renamed over: a reader never sees half a script. */
  int fd = open("upgrade.sh.tmp", O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0700);
  FILE *f = (fd >= 0) ? fdopen(fd, "w") : NULL;
  if (!f) {
    if (fd >= 0) close(fd);
    return false;
  }
  const char *exe = state->executable_path;
  bool is_bin = (strcasecmp(kind, "bin") == 0);
  bool is_staged = (strcasecmp(kind, "staged") == 0);

  fprintf(f, "#!/bin/bash\n");
  fprintf(f, "set -u\n");
  /* single-quoted once: no path byte ($, backtick, quote) expands (UT-2) */
  failback_quoted(f, "EXE", exe);
  failback_quoted(f, "ARCHIVE", archive);
  fprintf(f, "OLD_PID=%d\n", getpid());
  /* The bot execs this script, so OLD_PID is usually the script itself;
   * waiting on it would only burn 30 s of every restart. */
  fprintf(f, "for i in $(seq 1 30); do\n");
  fprintf(f, "  [ \"$OLD_PID\" = \"$$\" ] && break\n");
  fprintf(f, "  kill -0 $OLD_PID 2>/dev/null || break\n");
  fprintf(f, "  sleep 1\n");
  fprintf(f, "done\n");
  fprintf(f, "UPGRADE_DIR=\"./bot_build_tmp\"\n");
  /* One rollback path for every failure below: put <exe>.prev back and run
   * it, so a bot that cannot upgrade still comes back on the old build. */
  fprintf(f, "rollback() {\n");
  fprintf(f, "  echo \"[UPGRADE] FAILED: $1 — restoring previous build\"\n");
  fprintf(f, "  ./" FAILBACK_FILE " restore \"$1\"\n");
  fprintf(f, "  rm -rf \"$UPGRADE_DIR\" \"$ARCHIVE\"\n");
  fprintf(f, "  wait\n");
  fprintf(f, "  %s\n", SELF_RM);
  fprintf(f, "  exit 0\n");
  fprintf(f, "}\n");
  /* The failback's loop runs through every phase, so a hung build or a new
   * build that never confirms is undone even with no cron on this host. */
  fprintf(f, "./" FAILBACK_FILE " phase installing $$\n");
  /* The loop names this upgrade, so it stops once a later one owns the script. */
  fprintf(f, "FB_ID=$(cut -d'|' -f1 <\"" FAILBACK_STATE "\" 2>/dev/null)\n");
  fprintf(f, "( while ./" FAILBACK_FILE " tick \"$FB_ID\"; do sleep 10; done ) </dev/null >/dev/null 2>&1 &\n");
  /* the loop and rollback exist before anything can fail: no exit leaves the bot down */
  fprintf(f, "rm -rf \"$UPGRADE_DIR\"\n");
  fprintf(f, "mkdir \"$UPGRADE_DIR\" || rollback \"could not make the work directory\"\n");
  if (!is_staged)
  fprintf(f, "tar -xzf \"$ARCHIVE\" --strip-components=1 -C \"$UPGRADE_DIR\" "
             "2>/dev/null || rollback \"could not extract artifact\"\n");

  if (is_staged) {
    /* Fetched, built and selftested while the old build ran: only the swap is left. */
    fprintf(f, "NEW_BIN=\"" STAGE_DIR "/new\"\n");
    fprintf(f, "[ -x \"$NEW_BIN\" ] || rollback \"the staged build is gone\"\n");
  } else if (is_bin) {
    /* Prebuilt: the tarball holds the binary itself, no toolchain needed. */
    fprintf(f, "NEW_BIN=\"$UPGRADE_DIR/ircbot\"\n");
    fprintf(f, "[ -f \"$NEW_BIN\" ] || rollback \"artifact contains no ircbot binary\"\n");
    fprintf(f, "chmod 700 \"$NEW_BIN\"\n");
    /* No "run it once" probe here: ircbot has no --version flag and starting
     * a second instance would fight the one we are replacing.  The hub is the
     * health monitor — it waits for this node to reappear announcing the new
     * version and sends CMD_UPGRADE_ABORT if it never does. */
    fprintf(f, "[ -x \"$NEW_BIN\" ] || rollback \"artifact binary is not executable\"\n");
  } else {
    fprintf(f, "cd \"$UPGRADE_DIR\" || rollback \"build directory vanished\"\n");
    fprintf(f, "make clean >/dev/null 2>&1\n");
    fprintf(f, "make >make.log 2>&1\n");
    fprintf(f, "cd ..\n");
    fprintf(f, "NEW_BIN=\"$UPGRADE_DIR/ircbot\"\n");
    fprintf(f, "[ -f \"$NEW_BIN\" ] || rollback \"build failed (see $UPGRADE_DIR/make.log)\"\n");
    /* A prebuilt binary was selftested before the swap; a source build can
     * only be checked here, once it exists. */
    fprintf(f, "\"$NEW_BIN\" -selftest >/dev/null 2>&1 || rollback \"new build failed its selftest\"\n");
  }

  /* Atomic same-directory rename into place; <exe> was copied to <exe>.prev
   * (it stays in place until now), which we keep for the hub's rollback
   * window. */
  fprintf(f, "mv -f \"$NEW_BIN\" \"$EXE\" || rollback \"could not install new binary\"\n");
  fprintf(f, "chmod 700 \"$EXE\"\n");
  fprintf(f, "rm -f \"%s\"\n", PID_FILE);
  fprintf(f, "rm -rf \"$UPGRADE_DIR\" \"$ARCHIVE\" 2>/dev/null\n");
  /* From here the failback decides.  The marker stays either way, so a restored
   * build reports why on its first link. */
  fprintf(f, "rm -rf " STAGE_DIR " 2>/dev/null\n");
  fprintf(f, "./" FAILBACK_FILE " phase started $$\n");
  fprintf(f, "\"$EXE\" </dev/null >/dev/null 2>&1\n");
  fprintf(f, "wait\n");
  fprintf(f, "%s\n", SELF_RM);
  fprintf(f, "exit 0\n");

  (void)fchmod(fileno(f), 0700);
  bool synced = fflush(f) == 0 && fsync(fileno(f)) == 0;
  if (fclose(f) != 0 || !synced || rename("upgrade.sh.tmp", "upgrade.sh") != 0) {
    remove("upgrade.sh.tmp");
    return false;
  }
  return true;
}

/* Run the upgrade the hub just committed us to.  Returns false with *err set
 * when nothing was touched (the caller answers CMD_UPGRADE_RESULT fail and
 * stays on the current build); on success it does not return — the process is
 * replaced and reports in after the restart. */
bool updater_hub_commit(bot_state_t *state, const char *upgrade_id,
                        const char *target_ver, const char *variant, bool need_stage,
                        const char **err) {
  *err = NULL;
  if (!state || !upgrade_id || !target_ver) {
    *err = "malformed upgrade command";
    return false;
  }

  const char *want_variant = (variant && variant[0]) ? variant
                                                     : updater_host_variant();
  static char why_local[320];
  if (!hub_local_check(state, target_ver, want_variant, "", why_local,
                       sizeof(why_local)) ||
      !hub_set_tree(want_variant, why_local, sizeof(why_local))) {
    *err = why_local;
    return false;
  }
  log_message(L_INFO, state, "[UPGRADE] Hub commit %s: %s -> %s (variant %s)\n",
              upgrade_id, BOT_VERSION, target_ver, want_variant);

  manifest_row_t row;
  memset(&row, 0, sizeof(row));
  char archive[256] = "";
  bool staged = stage_ready_for(upgrade_id, target_ver);
  /* A hub's COMMIT swaps in a staged build only (review UT-4): the download
   * and the selftest below would hold the event loop for minutes. */
  if (!staged && need_stage) {
    *err = "no build is staged for this commit";
    return false;
  }
  if (staged) {
    usnprintf(row.kind, sizeof(row.kind), "staged");
    log_message(L_INFO, state, "[UPGRADE] Using the build staged for %s\n", target_ver);
  } else {
  updater_stage_clear();
  const char *verr = NULL;
  char *manifest = fetch_verified_manifest(&verr);
  if (!manifest) {
    *err = verr ? verr : "manifest fetch failed";
    return false;
  }

  static char why[320];
  manifest_row_t cands[MANIFEST_CANDIDATES_MAX];
  g_select_variant = want_variant;
  int nc = manifest_candidates(manifest, target_ver, cands, MANIFEST_CANDIDATES_MAX, why, sizeof(why));
  g_select_variant = NULL;
  free(manifest);
  if (nc <= 0) {
    *err = why[0] ? why : "no usable artifact";
    return false;
  }

  /* Every candidate in turn, best first (gnu, static, src: irchub plan
   * docs/plans/2026-11-20_artifact_choice_plan.md §2): the first whose
   * download, hash and -selftest pass is the one.  A source build is checked
   * by the script. */
  static char last_err[400];
  bool have = false;
  for (int ci = 0; ci < nc && !have; ci++) {
    row = cands[ci];
    const char *slash = strrchr(row.url, '/');
    if (!sanitize_filename(slash ? slash + 1 : "ircbot.tar.gz", archive,
                           sizeof(archive))) {
      *err = "artifact filename in manifest is not acceptable";
      return false;
    }
    /* Every release artifact is named "<product>-…tar.gz" (see the releases
     * repo README).  A base override that names the OTHER product's tree would
     * otherwise hand this daemon the wrong binary and install it over itself —
     * fail closed here instead, where nothing has been downloaded yet. */
    if (strncmp(archive, "ircbot-", 7) != 0) {
      *err = "manifest artifact " UPD_MARK_PRODUCT;
      return false;
    }
    log_message(L_INFO, state, "[UPGRADE] Fetching the %s artifact %s\n", row_label(&row), archive);
    const char *no = NULL;
    static char st_err[320];
    if (!download_file(row.url, archive)) {
      no = "artifact download failed";
    } else if (!verify_sha256(archive, row.hash)) {
      no = "artifact " UPD_MARK_SHA;
    } else if (strcasecmp(row.kind, "bin") == 0) {
      /* Run the NEW binary's -selftest before anything is swapped: CPU,
       * libraries and this very config, checked by the build that would have
       * to run on them. */
      if (!staged_selftest(archive, st_err, sizeof(st_err))) no = st_err;
      else
        log_message(L_INFO, state, "[UPGRADE] Staged %s (%s) passed its selftest\n", target_ver,
                    row_label(&row));
    }
    if (!no) {
      have = true;
      break;
    }
    remove(archive);
    usnprintf(last_err, sizeof(last_err), "the %s build: %s", row_label(&row), no);
    if (ci + 1 < nc)
      log_message(L_INFO, state, "[UPGRADE] %s; trying the %s build\n", last_err,
                  row_label(&cands[ci + 1]));
  }
  if (!have) {
    *err = last_err;
    return false;
  }
  }

  /* End the previous upgrade's failback before laying down anything of this
   * one.  Its loop may be inside finish(), which edits cron for a second or
   * more before removing the state, the script and upgrade.sh: whatever this
   * upgrade had written by then would go with them (nightly 2026-11-06).
   * "done" waits on the lock a tick holds, so that tick is over when it returns. */
  if (!failback_clear_checked()) {
    if (archive[0]) remove(archive);
    *err = "previous failback cleanup incomplete";
    return false;
  }

  /* Flush the live config, then snapshot the pair we may have to restore.
   * Both are copied: <exe> stays in place until the new one is renamed over it,
   * so there is never a moment with no binary there. */
  unsigned long saves = config_saves();
  config_write_with_state_pass(state);
  if (config_saves() == saves) {
    if (archive[0]) remove(archive);
    *err = "could not save the config before the swap";
    return false;
  }
  char prev_cfg[PATH_MAX];
  char prev_exe[PATH_MAX + 8];
  if (usnprintf(prev_cfg, sizeof(prev_cfg), "%s%s", CONFIG_FILE,
               UPGRADE_PREV_SUFFIX) >= (int)sizeof(prev_cfg) ||
      usnprintf(prev_exe, sizeof(prev_exe), "%s%s", state->executable_path,
               UPGRADE_PREV_SUFFIX) >= (int)sizeof(prev_exe)) {
    remove(archive);
    *err = "path too long for rollback snapshot";
    return false;
  }
  if (!copy_file(CONFIG_FILE, prev_cfg, 0600)) {
    remove(archive);
    *err = "could not snapshot config for rollback";
    return false;
  }
  char prev_tmp[PATH_MAX + 16];
  usnprintf(prev_tmp, sizeof(prev_tmp), "%s.tmp", prev_exe);
  if (!copy_file(state->executable_path, prev_tmp, 0700) ||
      rename(prev_tmp, prev_exe) != 0) {
    remove(prev_tmp);
    remove(prev_cfg);
    remove(archive);
    *err = "could not retain previous binary";
    return false;
  }
  /* From here a failure is the script's to handle: it restores <exe>.prev
   * and restarts the old build rather than leaving the node with no binary. */
  /* The channels this bot holds ops in right now: the new build reports done
   * only once it holds them again (see UPGRADE_OPS_WAIT). */
  char ops[UPGRADE_OPS_MAX] = "";
  for (chan_t *c = state->chanlist; c; c = c->next) {
    if (c->status != C_IN || !c->i_am_opped) continue;
    size_t ol = strlen(ops);
    if (ol + strlen(c->name) + 2 >= sizeof(ops)) break;
    usnprintf(ops + ol, sizeof(ops) - ol, "%s%s", ol ? " " : "", c->name);
  }
  if (!upgrade_marker_write(upgrade_id, target_ver, want_variant, ops) ||
      !write_hub_upgrade_script(state, row.kind, archive) ||
      !failback_stage(state->executable_path, upgrade_id,
                      strcasecmp(row.kind, "src") != 0, CONFIG_FILE, PID_FILE,
                      "upgrade.sh", state->hub_count ? "no hub link and IRC" : "no IRC")) {
    failback_clear();
    remove(UPGRADE_MARKER_FILE);
    remove(prev_exe);
    remove(prev_cfg);
    remove(archive);
    *err = "could not stage the upgrade script";
    return false;
  }

  int cron = failback_run("install");
  if (cron != 0)
    log_message(L_INFO, state,
                "[UPGRADE] No cron failback on this host (%d): it will not survive "
                "a reboot during this upgrade\n", cron);
  log_message(L_INFO, state, "[UPGRADE] Installing %s and restarting\n",
              target_ver);
  irc_printf(state, "QUIT :Upgrading to %s (hub-managed)...\r\n", target_ver);
  irc_disconnect(state);
  dcc_close_all(state, "Bot upgrading; closing.");
  hub_client_disconnect(state);
  close(state->pid_fd);
  sleep(1);

  execl("./upgrade.sh", "./upgrade.sh", NULL);
  /* exec failed: <exe> was never moved, so this node is still whole. */
  log_message(L_INFO, state, "[UPGRADE] Could not run upgrade.sh: %s\n",
              strerror(errno));
  failback_clear();
  remove(prev_exe);
  remove(prev_cfg);
  remove(archive);
  remove(UPGRADE_MARKER_FILE);
  /* CL-03: the old build is still in place, so start it rather than leave the node down. */
  execl(state->executable_path, state->executable_path, (char *)NULL);
  handle_fatal_error("execl upgrade.sh");
}
#else /* !HAVE_CURL */
int updater_check_cli(const char *variant) {
  (void)variant;
  printf("checkupdate: FAIL bot compiled without curl support\n");
  return 1;
}

void updater_check_for_updates(bot_state_t *state, const char *nick) {
  irc_printf(state, "PRIVMSG %s :Update feature unavailable - bot compiled without curl support.\r\n", nick);
}

void updater_perform_upgrade(bot_state_t *state, const char *nick,
                             const char *version_to_install) {
  (void)version_to_install;  /* Unused parameter */
  irc_printf(state, "PRIVMSG %s :Update feature unavailable - bot compiled without curl support.\r\n", nick);
}

bool updater_hub_prepare_check(bot_state_t *state, const char *target_ver,
                               const char *variant, const char *min_from,
                               char *reason, size_t reason_size) {
  (void)state; (void)target_ver; (void)variant; (void)min_from;
  usnprintf(reason, reason_size, "bot compiled without curl support");
  return false;
}

void updater_stage_start(const char *exe, const char *id, const char *ver, const char *variant) {
  (void)exe; (void)id; (void)ver; (void)variant;
}
void updater_stage_clear(void) {}
void updater_stage_unsaid(void) {}
int updater_stage_main(const char *ver, const char *variant) {
  (void)ver; (void)variant;
  return 1;
}
void updater_stage_boot_clean(void) {}
bool updater_tidy_tick(const bot_state_t *state, const char *exe) {
  (void)state; (void)exe;
  return false;
}
bool updater_stage_tick(char *id, size_t id_size, char *out, size_t out_size) {
  (void)id; (void)id_size; (void)out; (void)out_size;
  return false;
}
int updater_stage_state(const char *id, const char *ver, char *code, size_t code_size, char *note,
                        size_t note_size) {
  (void)id; (void)ver;
  usnprintf(code, code_size, "%s", "build");
  usnprintf(note, note_size, "%s", "bot compiled without curl support");
  return -1;
}

bool updater_hub_commit(bot_state_t *state, const char *upgrade_id,
                        const char *target_ver, const char *variant, bool need_stage,
                        const char **err) {
  (void)state; (void)upgrade_id; (void)target_ver; (void)variant; (void)need_stage;
  *err = "bot compiled without curl support";
  return false;
}
#endif /* HAVE_CURL */

/* bot_clock_rebase (bot.c): the updater's timers, moved by a wall-clock step.
 * Past stamps never end later than now; g_cron_next / g_tidy_next are deadlines
 * and keep their distance; 0 = never stays 0. */
void updater_clock_shift(long long d, time_t now) {
  time_t *past[] = {&g_cron_started, &g_cron_stat,
#ifdef HAVE_CURL
                    &g_stage_started, &g_stage_said, &g_stage_done,
#endif
                    &g_fetch_said, &g_build_said};
  for (size_t i = 0; i < sizeof(past) / sizeof(past[0]); i++) {
    time_t *t = past[i];
    if (*t <= 0) continue;
    *t += (time_t)d;
    if (*t < 1) *t = 1;
    if (*t > now) *t = now;
  }
  time_t *fut[] = {&g_cron_next,
#ifdef HAVE_CURL
                   &g_tidy_next,
#endif
  };
  for (size_t i = 0; i < sizeof(fut) / sizeof(fut[0]); i++) {
    time_t *t = fut[i];
    if (*t <= 0) continue;
    *t += (time_t)d;
    if (*t < 1) *t = 1;
  }
}

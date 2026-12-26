# Makefile for the modernized IRC bot
# Compiler: prefer gcc, fall back to clang, then cc, if gcc is not installed.
# An explicit `make CC=<compiler>` (command line / env) always wins.
ifeq ($(origin CC),default)
  CC := $(shell command -v gcc >/dev/null 2>&1 && echo gcc || \
                { command -v clang >/dev/null 2>&1 && echo clang; } || echo cc)
endif
$(info [build] using CC=$(CC))

# Set to 0 to disable curl support (update feature will be unavailable)
USE_CURL ?= 1

# Detect OS so feature-test macros and library paths stay correct per-platform.
UNAME_S := $(shell uname -s)

#FOR DEV
#CFLAGS = -Wall -Wextra -std=c11 -g
#FOR RELEASE
CFLAGS = -std=c11 -O2

# Warnings.  A production build (plain `make`, and what the release tooling
# runs) gets the standard set, WARN_STD.  `make dev` (= `make WARN=full`) adds
# the full development set on top, so no warning stays hidden while testing;
# the tree must stay warning-free under both.  Switching sets needs a
# `make clean` first (objects do not depend on the flags).
# Left out of the full set on purpose: -Wjump-misses-init (C++ compatibility
# only) and -Wformat-truncation=2 (flags bounded snprintf whose result is
# checked).
WARN ?= std
WARN_STD    = -Wall -Wextra -Wpedantic -Wshadow
WARN_COMMON = $(WARN_STD) -Wformat=2 -Wstrict-prototypes \
              -Wmissing-prototypes -Wmissing-declarations -Wold-style-definition \
              -Wnested-externs -Wbad-function-cast -Wcast-qual -Wcast-align \
              -Wpointer-arith -Wwrite-strings -Wundef -Wnull-dereference \
              -Wredundant-decls -Wvla -Wfloat-equal -Wdouble-promotion -Winit-self \
              -Wconversion -Wsign-conversion
# Checks only one compiler has (an unknown -W flag is itself a warning).
WARN_GCC    = -Wformat-overflow=2 -Wformat-signedness -Wlogical-op -Wduplicated-cond \
              -Wduplicated-branches -Wstringop-overflow=4 -Warray-bounds=2 \
              -Walloc-zero -Wtrampolines
WARN_CLANG  = -Wunreachable-code-aggressive -Wconditional-uninitialized \
              -Wmissing-variable-declarations -Wcomma -Wloop-analysis -Wassign-enum \
              -Wextra-semi
ifeq ($(WARN),full)
CC_IS_CLANG := $(shell $(CC) --version 2>/dev/null | grep -qi clang && echo 1)
ifeq ($(CC_IS_CLANG),1)
WARNFLAGS = $(WARN_COMMON) $(WARN_CLANG)
else
WARNFLAGS = $(WARN_COMMON) $(WARN_GCC)
endif
else
WARNFLAGS = $(WARN_STD)
endif
# WARNFLAGS go on the compile steps only: the link line carries CFLAGS, and a
# static link LTO-compiles code from the system's static libraries (Alpine's
# nghttp2, libpsl) under whatever warning flags it is given.

ifeq ($(UNAME_S),Linux)
# glibc + -std=c11 defines __STRICT_ANSI__ and hides POSIX symbols unless we
# explicitly request a POSIX/XSI environment.
CFLAGS += -D_POSIX_C_SOURCE=200809L -D_XOPEN_SOURCE=700
else
# FreeBSD / other BSD: do NOT define _POSIX_C_SOURCE/_XOPEN_SOURCE — doing so
# disables __BSD_VISIBLE and hides BSD extensions this code relies on
# (flock/LOCK_*, MSG_NOSIGNAL). The default (no feature macros) exposes
# POSIX+BSD. Ports also install third-party headers/libs under /usr/local.
CFLAGS += -I/usr/local/include
LDFLAGS += -L/usr/local/lib
endif


# Only code that is used ends up in the binary: every function and object in
# a section of its own, and the linker drops each section nothing references
# — ours, and the objects it pulls from static libraries.  Its own variable,
# on the link line itself, so a release build that sets LDFLAGS on the
# command line (tools/relcommon.py) keeps it.  macOS's linker calls it
# -dead_strip.
CFLAGS += -ffunction-sections -fdata-sections
ifeq ($(UNAME_S),Darwin)
GC_LDFLAGS = -Wl,-dead_strip
else
GC_LDFLAGS = -Wl,--gc-sections
endif

# Hardening (review 2026-12-13 MK-1): stack protector, FORTIFY, PIE, full RELRO,
# stack-clash and CET protection, each added only when this compiler and linker
# accept it (gcc 8.5 on Rocky 8, clang, the static musl release build, BSDs).
# Their own variables on the compile and link lines, like WARNFLAGS and
# GC_LDFLAGS, so a CFLAGS/LDFLAGS given on the command line (the release tooling
# sets LDFLAGS for the static build) keeps them.  -pie is left to the compiler's
# default for a -static link (static-pie there, checked by the release gate).
# `make HARDEN=0` turns them all off.
comma := ,
HARDEN ?= 1
ifeq ($(HARDEN),1)
hflag_ok = $(shell echo 'int main(void){return 0;}' | $(CC) -x c $(1) -o /dev/null - >/dev/null 2>&1 && echo ok)
HARDEN_CFLAGS :=
HARDEN_LDFLAGS :=
ifeq ($(call hflag_ok,-fstack-protector-strong),ok)
HARDEN_CFLAGS += -fstack-protector-strong
endif
ifeq ($(call hflag_ok,-fstack-clash-protection),ok)
HARDEN_CFLAGS += -fstack-clash-protection
endif
ifeq ($(call hflag_ok,-fcf-protection),ok)
HARDEN_CFLAGS += -fcf-protection
endif
# FORTIFY needs optimisation, and some distributions' compilers already define
# it (Ubuntu: level 3): do not lower that to 2.
ifneq ($(filter -O1 -O2 -O3 -Os,$(CFLAGS)),)
ifeq ($(shell echo | $(CC) -E -dM $(filter -O%,$(CFLAGS)) -x c - 2>/dev/null | grep -c _FORTIFY_SOURCE),0)
HARDEN_CFLAGS += -D_FORTIFY_SOURCE=2
endif
endif
ifeq ($(call hflag_ok,-fPIE),ok)
HARDEN_CFLAGS += -fPIE
ifeq ($(findstring -static,$(LDFLAGS)),)
ifeq ($(call hflag_ok,-fPIE -pie),ok)
HARDEN_LDFLAGS += -pie
endif
endif
endif
ifeq ($(call hflag_ok,-Wl$(comma)-z$(comma)relro$(comma)-z$(comma)now),ok)
HARDEN_LDFLAGS += -Wl,-z,relro,-z,now
endif
# A non-executable stack stated to the linker, not left to the objects' notes:
# the static musl build LTO-links Alpine libraries whose mixed -Wa options make
# lto-wrapper drop --noexecstack ("dropping all '-Xassembler' options").
ifeq ($(call hflag_ok,-Wl$(comma)-z$(comma)noexecstack),ok)
HARDEN_LDFLAGS += -Wl,-z,noexecstack
endif
endif

# The DNS resolver threads (bot_resolve.c).  Its own variable on the compile and
# link lines, like WARNFLAGS and GC_LDFLAGS, so a CFLAGS/LDFLAGS given on the
# command line (the release tooling's static build) keeps it.
THREADFLAGS = -pthread

# make TEST_HOOKS=1: compile in the IRC_TEST_HOOKS test hooks (the testnet's
# builds: .ircbot.test_clock steps the bot's wall clock).  Never for a
# release: mkreleases.py refuses a hooked binary.
ifdef TEST_HOOKS
CFLAGS += -DIRC_TEST_HOOKS
endif

# Add HAVE_CURL flag if curl support is enabled
ifeq ($(USE_CURL),1)
CFLAGS += -DHAVE_CURL
LDFLAGS += -lssl -lcrypto -lcurl
else
LDFLAGS += -lssl -lcrypto
endif

# Source files
SRCS = main.c utf8_cut.c cli_fmt.c field_codec.c cfg_delta.c pool_rec.c pool.c elf_needs.c ca_certs.c bot_resolve.c bot.c config.c channel.c hub_client.c irc_client.c irc_parser.c commands.c utils.c logging.c auth.c bot_comms.c crypto.c dcc.c sendq.c chanlive.c chancfg.c glob_overlap.c chanenf.c chanflood.c botflood.c chancmd.c access.c

# Object files
OBJS = $(SRCS:.c=.o)

# Executable name
TARGET = ircbot

.PHONY: all clean keygen bot-auth dev

all: $(TARGET)

# Development / test build: the daemon and keygen under the full warning set.
dev:
	@$(MAKE) --no-print-directory WARN=full all keygen bot-auth

# utils/keygen.c + bcrypt_pbkdf.[ch] are byte-identical to their irchub
# copies (self-contained, OpenSSL only).  Not part of `all`: build it where
# users make their keys.
keygen: utils/keygen

utils/keygen: utils/keygen.c utils/bcrypt_pbkdf.c utils/bcrypt_pbkdf.h
	$(CC) $(CFLAGS) $(WARNFLAGS) $(HARDEN_CFLAGS) -o $@ utils/keygen.c utils/bcrypt_pbkdf.c -lcrypto $(GC_LDFLAGS) $(HARDEN_LDFLAGS)

# The POSIX bot-auth client / key holder with the same hardening (the Windows
# build is by hand, see the comment in utils/bot-auth.c).  Not part of `all`.
bot-auth: utils/bot-auth

utils/bot-auth: utils/bot-auth.c
	$(CC) $(CFLAGS) $(WARNFLAGS) $(HARDEN_CFLAGS) -o $@ utils/bot-auth.c -lcrypto $(GC_LDFLAGS) $(HARDEN_LDFLAGS)

$(TARGET): $(OBJS)
	$(CC) $(CFLAGS) $(THREADFLAGS) -o $(TARGET) $(OBJS) $(LDFLAGS) $(GC_LDFLAGS) $(HARDEN_LDFLAGS)
	@chmod 700 $(TARGET)

%.o: %.c bot.h bot_resolve.h ca_certs.h cfg_delta.h elf_needs.h pool_rec.h cli_fmt.h field_codec.h utf8_cut.h
	$(CC) $(CFLAGS) $(THREADFLAGS) $(WARNFLAGS) $(HARDEN_CFLAGS) -c $< -o $@

clean:
	rm -f $(OBJS) $(TARGET) utils/keygen utils/bot-auth

install:
	rm -rf $(OBJS) *.c *.h README.md LICENSE Makefile .gitignore .git releases

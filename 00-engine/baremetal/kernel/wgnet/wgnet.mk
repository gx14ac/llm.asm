# kernel/wgnet: bmnet with a WireGuard interface (included by ../../Makefile).
#
# The image is bmnet.asm assembled with -DNET_WG. WireGuard itself is
# noisetun (https://github.com/runetale/noisetun), built with no operating
# system and no C library and linked with kernel/wgnet/wgnet.c into a blob
# the image carries.
#
#   make bmnet-wg WGNET_NOISETUN=<noisetun tree> WGNET_SODIUM=<libsodium tree> \
#                 WGNET_CONF=<wg.conf>
#   make bmnet-wg-test WGNET_NOISETUN=... WGNET_SODIUM=... \
#                 WGNET_NOISETUN_LIB=<hosted libwireguard.a>
#
# WGNET_CONF is described in kernel/wgnet/wgnet.c. It holds the private key
# and is copied into the image, so keep both as you would keep the key.
# WGNET_DEFS=-DNET_WG_ONLY answers TCP (the HTTP API) through the tunnel
# only. Needs zig for the blob (kernel/wgnet/build.sh: WGNET_CC for another
# toolchain); the test also needs qemu-system-x86_64, a C compiler, and
# libsodium and libcrypto for the host's end of the tunnel.

WGNET_NOISETUN ?=
WGNET_SODIUM ?=
WGNET_CONF ?=
WGNET_NOISETUN_LIB ?=
WGNET_DEFS ?=
WGNET_PEER_CFLAGS ?= $(shell pkg-config --cflags libsodium libcrypto 2>/dev/null)
WGNET_PEER_LIBS ?= $(shell pkg-config --libs libsodium libcrypto 2>/dev/null) -lpthread
BMNETWG := build/bmnet-wg
BMNETWG_TEST := build/bmnet-wg-test
WGNET_SRC := $(wildcard kernel/wgnet/*.inc)
BMNETWG_DEPS := bmnet.asm efi_header.inc hal/net_ops.inc \
	$(wildcard drivers/net_snp/*.inc net/*.inc) $(WGNET_SRC)

.PHONY: bmnet-wg bmnet-wg-test $(BMNETWG)/nasm.flags.force

bmnet-wg: $(BMNETWG)/BOOTX64.EFI

$(BMNETWG)/nasm.flags: $(BMNETWG)/nasm.flags.force
	mkdir -p $(BMNETWG)
	@printf '%s\n' '$(WGNET_DEFS)' > $@.tmp
	@cmp -s $@ $@.tmp 2>/dev/null && rm -f $@.tmp || mv -f $@.tmp $@

$(BMNETWG)/wgnet.bin: kernel/wgnet/wgnet.c kernel/wgnet/wgnet.ld kernel/wgnet/build.sh
	@test -n "$(WGNET_NOISETUN)" && test -n "$(WGNET_SODIUM)" || \
	  { echo "set WGNET_NOISETUN and WGNET_SODIUM (see kernel/wgnet/wgnet.mk)" >&2; exit 1; }
	mkdir -p $(BMNETWG)
	kernel/wgnet/build.sh $(WGNET_NOISETUN) $(WGNET_SODIUM) $(CURDIR)/$(BMNETWG)/blob
	cp $(BMNETWG)/blob/wgnet.bin $@

$(BMNETWG)/BOOTX64.EFI: $(BMNETWG_DEPS) $(BMNETWG)/wgnet.bin $(WGNET_CONF) $(BMNETWG)/nasm.flags
	@test -n "$(WGNET_CONF)" || { echo "set WGNET_CONF (see kernel/wgnet/wgnet.mk)" >&2; exit 1; }
	mkdir -p $(BMNETWG)/inc
	cp $(BMNETWG)/wgnet.bin $(BMNETWG)/inc/wgnet.bin
	cp $(WGNET_CONF) $(BMNETWG)/inc/wg.conf
	nasm -Werror -DNET_WG $(WGNET_DEFS) -I$(BMNETWG)/inc/ -f bin $< -o $@

# The test makes its own keys and its own image.
$(BMNETWG_TEST)/wg_peer: kernel/wgnet/tests/wg_peer.c $(WGNET_NOISETUN_LIB)
	@test -n "$(WGNET_NOISETUN_LIB)" || \
	  { echo "set WGNET_NOISETUN_LIB to a hosted noisetun build's libwireguard.a" >&2; exit 1; }
	mkdir -p $(BMNETWG_TEST)
	$(CC) -O2 -Wall -Wextra -I$(WGNET_NOISETUN)/include -I$(WGNET_NOISETUN)/src \
	  $(WGNET_PEER_CFLAGS) -o $@ $< $(WGNET_NOISETUN_LIB) $(WGNET_PEER_LIBS)

bmnet-wg-test: $(BMNETWG)/wgnet.bin $(BMNETWG_TEST)/wg_peer $(BMNETWG_DEPS)
	mkdir -p $(BMNETWG_TEST)/inc
	$(BMNETWG_TEST)/wg_peer genconf $(BMNETWG_TEST)/inc/wg.conf $(BMNETWG_TEST)/peer.state
	cp $(BMNETWG)/wgnet.bin $(BMNETWG_TEST)/inc/wgnet.bin
	nasm -Werror -DNET_WG $(WGNET_DEFS) -I$(BMNETWG_TEST)/inc/ -f bin bmnet.asm -o $(BMNETWG_TEST)/BOOTX64.EFI
	QUIT=1 kernel/wgnet/tests/run_qemu.sh $(BMNETWG_TEST)/BOOTX64.EFI $(BMNETWG_TEST)/wg_peer \
	  $(BMNETWG_TEST)/peer.state $(BMNETWG_TEST)/run

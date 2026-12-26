# kernel/wgnet: bmnet with a WireGuard interface (included by ../../Makefile).
#
# The image is bmnet.asm assembled with -DNET_WG. WireGuard itself is
# noisetun (https://github.com/runetale/noisetun), built with no operating
# system and no C library and linked with kernel/wgnet/wgnet.c into a blob
# the image carries.
#
#   make bmnet-wg WGNET_NOISETUN=<noisetun tree> WGNET_SODIUM=<libsodium tree>
#   make bmnet-wg-test WGNET_NOISETUN=... WGNET_SODIUM=... \
#                 WGNET_NOISETUN_LIB=<hosted libwireguard.a>
#
# The image reads its configuration (kernel/wgnet/wgnet.c) from
# \EFI\NET\WG.CONF on the volume it boots from; without the file it runs
# with the tunnel off. For media made by the rules above:
#   mmd -i build/bmnet-wg/optical/esp.img ::/EFI/NET
#   mcopy -i build/bmnet-wg/optical/esp.img wg.conf ::/EFI/NET/WG.CONF
# WGNET_DEFS=-DNET_WG_ONLY answers TCP (the HTTP API) through the tunnel
# only. Needs zig for the blob (kernel/wgnet/build.sh: WGNET_CC for another
# toolchain); the test also needs qemu-system-x86_64, a C compiler, and
# libsodium and libcrypto for the host's end of the tunnel.

WGNET_NOISETUN ?=
WGNET_SODIUM ?=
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

$(BMNETWG)/BOOTX64.EFI: $(BMNETWG_DEPS) $(BMNETWG)/wgnet.bin $(BMNETWG)/nasm.flags
	mkdir -p $(BMNETWG)/inc
	cp $(BMNETWG)/wgnet.bin $(BMNETWG)/inc/wgnet.bin
	nasm -Werror -DNET_WG $(WGNET_DEFS) -I$(BMNETWG)/inc/ -f bin $< -o $@

# The test makes its own keys.
$(BMNETWG_TEST)/wg_peer: kernel/wgnet/tests/wg_peer.c $(WGNET_NOISETUN_LIB)
	@test -n "$(WGNET_NOISETUN_LIB)" || \
	  { echo "set WGNET_NOISETUN_LIB to a hosted noisetun build's libwireguard.a" >&2; exit 1; }
	mkdir -p $(BMNETWG_TEST)
	$(CC) -O2 -Wall -Wextra -I$(WGNET_NOISETUN)/include -I$(WGNET_NOISETUN)/src \
	  $(WGNET_PEER_CFLAGS) -o $@ $< $(WGNET_NOISETUN_LIB) $(WGNET_PEER_LIBS)

bmnet-wg-test: $(BMNETWG)/BOOTX64.EFI $(BMNETWG_TEST)/wg_peer
	$(BMNETWG_TEST)/wg_peer genconf $(BMNETWG_TEST)/wg.conf $(BMNETWG_TEST)/peer.state
	QUIT=1 kernel/wgnet/tests/run_qemu.sh $(BMNETWG)/BOOTX64.EFI $(BMNETWG_TEST)/wg.conf \
	  $(BMNETWG_TEST)/wg_peer $(BMNETWG_TEST)/peer.state $(BMNETWG_TEST)/run

# The same interface in loader.asm, the image that leaves UEFI boot services
# and drives the NIC itself: add NASMFLAGS="-DNET_WG -Ibuild/bmnet-wg/inc/"
# to any loader target. The test boots it with no GPU, model or NVIDIA
# firmware (tests/loader_standins.py) and runs the same checks.
LOADERWG := build/loader-wg-test
.PHONY: loader-wg-test
$(LOADERWG)/BOOTX64.EFI: loader.asm $(wildcard *.inc ui/*.inc drivers/nvidia_ga10x/* tests/*.inc) $(NET_DEPS) \
		$(wildcard kernel/wgnet/*.inc) kernel/wgnet/tests/loader_standins.py $(BMNETWG)/wgnet.bin
	mkdir -p $(LOADERWG)/inc
	test ! -e build/manifest.inc -a ! -e build/ga102_blobs.inc   # the stand-ins must be the ones found
	python3 kernel/wgnet/tests/loader_standins.py $(LOADERWG)/inc $(LOADERWG)/volume
	cp $(BMNETWG)/wgnet.bin $(LOADERWG)/inc/wgnet.bin
	nasm -Wall -Werror -w-reloc-abs-dword -w-reloc-abs-qword -DGPU_TARGET_GA10X -DFAST_DEV -DNET_WG \
	  -I$(LOADERWG)/inc/ -f bin $< -o $@

loader-wg-test: $(LOADERWG)/BOOTX64.EFI $(BMNETWG_TEST)/wg_peer
	$(BMNETWG_TEST)/wg_peer genconf $(LOADERWG)/wg.conf $(LOADERWG)/peer.state
	VOLUME=$(LOADERWG)/volume kernel/wgnet/tests/run_qemu.sh $(LOADERWG)/BOOTX64.EFI $(LOADERWG)/wg.conf \
	  $(BMNETWG_TEST)/wg_peer $(LOADERWG)/peer.state $(LOADERWG)/run

# Either image left running in QEMU with its console on the terminal, and a
# wireproxy configuration for the host's end (kernel/wgnet/tests/play.sh).
.PHONY: bmnet-wg-play loader-wg-play
bmnet-wg-play: $(BMNETWG)/BOOTX64.EFI $(BMNETWG_TEST)/wg_peer
	kernel/wgnet/tests/play.sh $(BMNETWG)/BOOTX64.EFI $(BMNETWG_TEST)/wg_peer $(BMNETWG_TEST)/play

loader-wg-play: $(LOADERWG)/BOOTX64.EFI $(BMNETWG_TEST)/wg_peer
	VOLUME=$(LOADERWG)/volume kernel/wgnet/tests/play.sh $(LOADERWG)/BOOTX64.EFI $(BMNETWG_TEST)/wg_peer $(LOADERWG)/play

#!/bin/sh
# Builds the wgnet blob: noisetun for a host with no operating system and no
# C library (its scripts/build_bare.sh), kernel/wgnet/wgnet.c, and the link
# into one position-independent flat binary that wgnet.inc loads.
#
#   kernel/wgnet/build.sh <noisetun tree> <libsodium source tree> <output dir>
#
# Writes <output dir>/wgnet.bin. Needs zig (zig cc, zig ar, zig objcopy), or
# WGNET_CC, WGNET_AR and WGNET_OBJCOPY set to an x86-64 toolchain that
# targets no OS. The environment's CC is not used: it is the host's.
#
# Flags, and why:
#   -fpie            the blob is loaded wherever firmware has room
#   -mno-red-zone    firmware interrupts run on the interrupted stack
#   WG_MEMORY_CONSTRAINED, WG_MAX_SEGMENT_SIZE=1700
#                    bounded packet pools of one-packet buffers: the stack
#                    hands over single packets, never coalesced ones

set -eu

here=$(cd "$(dirname "$0")" && pwd)
noisetun=${1:?usage: $0 <noisetun tree> <libsodium source tree> <output dir>}
sodium=${2:?usage: $0 <noisetun tree> <libsodium source tree> <output dir>}
out=${3:?usage: $0 <noisetun tree> <libsodium source tree> <output dir>}

CC=${WGNET_CC:-zig cc -target x86_64-freestanding-none}
AR=${WGNET_AR:-zig ar}
OBJCOPY=${WGNET_OBJCOPY:-zig objcopy}
abi="-fpie -fvisibility=hidden -mno-red-zone -DWG_MEMORY_CONSTRAINED=1 -DWG_MAX_SEGMENT_SIZE=1700"

mkdir -p "$out"
CC="$CC" AR="$AR" CFLAGS="$abi" LDFLAGS= "$noisetun/scripts/build_bare.sh" "$sodium" "$out/noisetun"

# shellcheck disable=SC2086
$CC -std=c11 -O2 -ffreestanding -fbuiltin -fno-stack-protector -Wall -Wextra $abi \
    -DWG_PLATFORM_BARE=1 -DWG_PLATFORM_COOP=1 -DWG_USE_OPENSSL=0 \
    -isystem "$noisetun/src/platform/bare/include" \
    -I"$noisetun/include" -I"$noisetun/src" \
    -c "$here/wgnet.c" -o "$out/wgnet.o"

# shellcheck disable=SC2086
$CC -nostdlib -pie -Wl,--no-dynamic-linker -Wl,-z,norelro -Wl,--build-id=none \
    -Wl,-e,wgnet_init -Wl,--strip-debug \
    -Wl,-T,"$here/wgnet.ld" -o "$out/wgnet.elf" \
    "$out/wgnet.o" "$out/noisetun/libnoisetun_bare.a"

$OBJCOPY -O binary "$out/wgnet.elf" "$out/wgnet.bin"
echo "built $out/wgnet.bin ($(wc -c <"$out/wgnet.bin" | tr -d ' ') bytes)"

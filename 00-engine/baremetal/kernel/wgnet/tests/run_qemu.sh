#!/bin/sh
# Boots a wgnet image in QEMU/OVMF and checks the tunnel from the host with
# kernel/wgnet/tests/wg_peer: handshake, ICMP echo and HTTP on the tunnel
# address. Needs no root and no disk-image tools: the image directory is
# served to the guest as a FAT drive.
#
#   run_qemu.sh <BOOTX64.EFI> <wg.conf> <wg_peer binary> <peer.state> <work dir>
#
# <wg.conf> is put on the boot volume as \EFI\NET\WG.CONF, where the image
# reads it.
#
#   TIMEOUT   seconds to wait for the handshake (default 90)
#   VOLUME    a directory whose files are also put on the boot volume
#   AFTER     a shell command run on the host once the peer has finished and
#             before QEMU stops; "{log}" is replaced by the serial log's path.
#             Its exit status is added to this script's.
#   QUIT=1    then type q on the image's console and require a clean reset
#   WG_PORT, HTTP_PORT   the host ports forwarded to the image's UDP port
#             51820 and TCP port 8080 (default 51820 and 18080), to run
#             beside another image
#   OVMF_CODE, OVMF_VARS   firmware; default: the pair QEMU ships
#
# The guest reaches the host as 10.0.2.2 (QEMU user networking), so the
# image's configuration names endpoint=10.0.2.2:<wg_peer's port>. Guest TCP
# port 8080 is forwarded to 127.0.0.1:18080 for AFTER, and guest UDP port
# 51820 to 127.0.0.1:51820 for the peer that wg_peer adds while running.
# Exit status 0 if every check passed.

set -u

efi=${1:?usage: $0 <BOOTX64.EFI> <wg.conf> <wg_peer binary> <peer.state> <work dir>}
conf=${2:?}
peer_bin=${3:?}
state=${4:?}
work=${5:?}
wait_s=${TIMEOUT:-90}

qemu=$(command -v qemu-system-x86_64) || { echo "qemu-system-x86_64 not found" >&2; exit 2; }
share=$(dirname "$(dirname "$(readlink -f "$qemu")")")/share/qemu
code=${OVMF_CODE:-$share/edk2-x86_64-code.fd}
vars=${OVMF_VARS:-$share/edk2-i386-vars.fd}

mkdir -p "$work/esp/EFI/BOOT" "$work/esp/EFI/NET"
cp "$efi" "$work/esp/EFI/BOOT/BOOTX64.EFI"
[ -z "${VOLUME:-}" ] || cp -R "$VOLUME"/. "$work/esp/"
if [ "$conf" = - ]; then rm -f "$work/esp/EFI/NET/WG.CONF"; else cp "$conf" "$work/esp/EFI/NET/WG.CONF"; fi
cp "$vars" "$work/vars.fd" && chmod u+w "$work/vars.fd"
log=$work/qemu.log
: >"$log"
rm -f "$work/console.in"
mkfifo "$work/console.in"

qemu-system-x86_64 -machine q35,accel=tcg -cpu max -m 2G -smp 1 -display none -vga std \
    -serial stdio -monitor none -no-reboot \
    -netdev user,id=n0,hostfwd=tcp:127.0.0.1:${HTTP_PORT:-18080}-:8080,hostfwd=udp:127.0.0.1:${WG_PORT:-51820}-:51820 \
    -device e1000,netdev=n0,mac=52:54:00:12:34:56 \
    -object filter-dump,id=pcap0,netdev=n0,file="$work/net.pcap" \
    -drive if=pflash,unit=0,format=raw,readonly=on,file="$code" \
    -drive if=pflash,unit=1,format=raw,file="$work/vars.fd" \
    -drive format=raw,file=fat:rw:"$work/esp" <"$work/console.in" >"$log" 2>&1 &
qemu_pid=$!
exec 3>"$work/console.in" # hold the console open

# The bearer token the image prints, for the HTTP check.
token=
i=0
while [ $i -lt 90 ] && [ -z "$token" ]; do
    token=$(sed -n 's/.*NET: Bearer \([0-9a-f]\{32\}\).*/\1/p' "$log" | head -1)
    i=$((i + 1))
    [ -z "$token" ] && sleep 1
done

rc=0
# shellcheck disable=SC2086
WG_PEER_ENDPOINT=127.0.0.1:${WG_PORT:-51820} "$peer_bin" run "$state" "$wait_s" $token || rc=1

if [ -n "${AFTER:-}" ]; then
    after=$(echo "$AFTER" | sed "s|{log}|$log|g")
    sh -c "$after" || rc=1
fi

if [ "${QUIT:-}" = 1 ]; then
    printf q >&3
    i=0
    while [ $i -lt 30 ] && kill -0 $qemu_pid 2>/dev/null; do
        sleep 1
        i=$((i + 1))
    done
    if grep -q 'ResetSystem(cold)' "$log" && ! kill -0 $qemu_pid 2>/dev/null; then
        echo "PASS quit: the device closed and the image reset"
    else
        echo "FAIL quit: no clean reset"
        rc=1
    fi
fi

exec 3>&-
kill $qemu_pid 2>/dev/null
wait $qemu_pid 2>/dev/null
rm -f "$work/console.in"
exit $rc

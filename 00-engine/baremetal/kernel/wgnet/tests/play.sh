#!/bin/sh
# Boots a wgnet image in QEMU/OVMF and leaves it running, with its console
# on this terminal, for trying the tunnel by hand from the host.
#
#   play.sh <BOOTX64.EFI> <wg_peer binary> <work dir>
#
# Makes new keys, puts the image's \EFI\NET\WG.CONF on the boot volume and
# writes two helpers for another terminal. Both are the host's end of the
# tunnel as one unprivileged process, noisetun as in the image
# (kernel/wgnet/tests/wg_peer.c), started for each call:
#
#   <work dir>/api <path> [<JSON body>]   a GET, or with a body a POST, to
#                                         the API at the tunnel address
#   <work dir>/ctl <line>...              a control request: "get=1", or
#                                         "set=1" and the lines of a UAPI set
#
# api sends the bearer token the image printed on its console ("NET: Bearer
# ..."), which is also kept in <work dir>/console.log.
#
# For another WireGuard at the host's end there is <work dir>/wireproxy.conf:
# wireproxy (https://github.com/pufferffish/wireproxy) is wireguard-go in one
# unprivileged process that offers the tunnel as a SOCKS5 proxy. It takes
# the same UDP port, so stop it before using api or ctl:
#
#   wireproxy -c <work dir>/wireproxy.conf
#   curl -x socks5h://127.0.0.1:1080 -H "Authorization: Bearer <token>" \
#        http://10.77.0.2:8080/v1/models
#
# Ctrl-C stops QEMU.
#
#   VOLUME    a directory whose files are also put on the boot volume
#   VERBOSE=1 noisetun's log on the console
#   PEER_PORT the host end's UDP port (default 51900)
#   WG_PORT   the host port forwarded to the image's UDP port 51820
#             (default 51820)
#   HTTP_PORT the host port forwarded to the image's TCP port 8080, the API
#             outside the tunnel (default 18080)
#   OVMF_CODE, OVMF_VARS   firmware; default: the pair QEMU ships
#
# The image is 10.77.0.2 and the host's end 10.77.0.1, its control peer.
# The guest's traffic is recorded in <work dir>/net.pcap.

set -eu

efi=${1:?usage: $0 <BOOTX64.EFI> <wg_peer binary> <work dir>}
peer_bin=${2:?}
work=${3:?}
peer_port=${PEER_PORT:-51900}
wg_port=${WG_PORT:-51820}
http_port=${HTTP_PORT:-18080}

qemu=$(command -v qemu-system-x86_64) || { echo "qemu-system-x86_64 not found" >&2; exit 2; }
share=$(dirname "$(dirname "$(readlink -f "$qemu")")")/share/qemu
code=${OVMF_CODE:-$share/edk2-x86_64-code.fd}
vars=${OVMF_VARS:-$share/edk2-i386-vars.fd}

mkdir -p "$work/esp/EFI/BOOT" "$work/esp/EFI/NET"
peer_bin=$(cd "$(dirname "$peer_bin")" && pwd)/$(basename "$peer_bin")
work=$(cd "$work" && pwd)
"$peer_bin" genconf "$work/wg.conf" "$work/peer.state" "$peer_port"
chmod 600 "$work/wg.conf" "$work/peer.state"
[ -z "${VERBOSE:-}" ] || echo "log=verbose" >>"$work/wg.conf"
python3 - "$work/peer.state" "$work/wireproxy.conf" "$peer_port" "$wg_port" <<'PY'
import base64, os, sys
kv = dict(l.strip().split("=", 1) for l in open(sys.argv[1]) if "=" in l)
b64 = lambda h: base64.b64encode(bytes.fromhex(h)).decode()
fd = os.open(sys.argv[2], os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
os.write(fd, f"""[Interface]
Address = 10.77.0.1/32
PrivateKey = {b64(kv["private_key"])}
ListenPort = {sys.argv[3]}
MTU = 1420

[Peer]
PublicKey = {b64(kv["public_key"])}
AllowedIPs = 10.77.0.2/32
Endpoint = 127.0.0.1:{sys.argv[4]}
PersistentKeepalive = 25

[Socks5]
BindAddress = 127.0.0.1:1080
""".encode())
PY

cp "$efi" "$work/esp/EFI/BOOT/BOOTX64.EFI"
[ -z "${VOLUME:-}" ] || cp -R "$VOLUME"/. "$work/esp/"
cp "$work/wg.conf" "$work/esp/EFI/NET/WG.CONF"
cp "$vars" "$work/vars.fd" && chmod u+w "$work/vars.fd"

: >"$work/console.log"
cat >"$work/api" <<API
#!/bin/sh
# api <path> [<JSON body>]: the image's API through the tunnel.
token=\$(sed -n 's/.*NET: Bearer \\([0-9a-f]\\{32\\}\\).*/\\1/p' "$work/console.log" | head -1)
[ -n "\$token" ] || { echo "no token in $work/console.log yet: has the image printed NET: Bearer?" >&2; exit 1; }
WG_PEER_ENDPOINT=127.0.0.1:$wg_port exec "$peer_bin" http "$work/peer.state" "\$token" "\$@"
API
cat >"$work/ctl" <<CTL
#!/bin/sh
# ctl <line>...: a control request to the image through the tunnel.
WG_PEER_ENDPOINT=127.0.0.1:$wg_port exec "$peer_bin" ctl "$work/peer.state" "\$@"
CTL
chmod +x "$work/api" "$work/ctl"

cat <<MSG
In another terminal:
  $work/api /v1/models
  $work/ctl get=1
Ctrl-C stops QEMU.

MSG

exec qemu-system-x86_64 -machine q35,accel=tcg -cpu max -m 2G -smp 1 -display none -vga std \
    -chardev stdio,id=con,signal=on,logfile="$work/console.log",logappend=off \
    -serial chardev:con -monitor none -no-reboot \
    -netdev user,id=n0,hostfwd=tcp:127.0.0.1:$http_port-:8080,hostfwd=udp:127.0.0.1:$wg_port-:51820 \
    -device e1000,netdev=n0,mac=52:54:00:12:34:56 \
    -object filter-dump,id=pcap0,netdev=n0,file="$work/net.pcap" \
    -drive if=pflash,unit=0,format=raw,readonly=on,file="$code" \
    -drive if=pflash,unit=1,format=raw,file="$work/vars.fd" \
    -drive format=raw,file=fat:rw:"$work/esp"

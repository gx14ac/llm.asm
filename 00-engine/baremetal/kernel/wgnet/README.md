# wgnet: a WireGuard interface for the bare-metal network stack

`bmnet` (the network slice: ARP, IPv4, ICMP, DHCP, TCP and the OpenAI-compatible HTTP server, with a mock engine) with a second interface under its IPv4 layer: a WireGuard tunnel. Peers that hold a key reach the API at the tunnel address; with `NET_WG_ONLY` nobody else reaches it at all.

WireGuard is [noisetun](https://github.com/runetale/noisetun), in C, built with no operating system and no C library (`WG_PLATFORM_BARE`). It is linked with `wgnet.c` into a position-independent blob that the image carries, loads and relocates. Its threads are fibers on the stack's one thread, so the tunnel moves only when the stack polls for frames.

## Build

```sh
# from 00-engine/baremetal
make bmnet-wg WGNET_NOISETUN=<noisetun tree> WGNET_SODIUM=<libsodium 1.0.20 source tree> \
              WGNET_CONF=<wg.conf>            # build/bmnet-wg/BOOTX64.EFI
make bmnet-wg ... WGNET_DEFS=-DNET_WG_ONLY    # TCP through the tunnel only
```

Needs `nasm` and `zig` (the blob's cross compiler; `WGNET_CC`, `WGNET_AR` and `WGNET_OBJCOPY` select another). An image built without `-DNET_WG` is byte for byte the upstream `bmnet`.

## Configuration

A UAPI "set" body, as `wg(8)` sends it (keys in hex), plus two lines of its own:

```
address=10.77.0.2/24                  # tunnel address; this subnet is routed into the tunnel
private_key=<64 hex digits>
listen_port=51820
public_key=<the peer's, 64 hex digits>
endpoint=192.168.1.10:51820
allowed_ip=10.77.0.1/32
persistent_keepalive_interval=25
log=verbose                           # optional: noisetun's log on the console
```

The file is copied into the image. It holds the private key, so keep the image as you would keep the key.

## Test

```sh
make bmnet-wg-test WGNET_NOISETUN=... WGNET_SODIUM=... \
                   WGNET_NOISETUN_LIB=<a hosted noisetun build's libwireguard.a>
```

Boots the image in QEMU/OVMF with new keys and runs `tests/wg_peer` on the host as the other end: a WireGuard peer in one process, with no TUN device and no privileges. It checks the handshake, an ICMP echo and `GET /v1/models` over TCP, all at the tunnel address, and then that `q` closes the device and resets. Needs `qemu-system-x86_64`, a C compiler, libsodium and libcrypto; no root and no disk-image tools.

## How it meets the stack

| Where | What |
|---|---|
| `net_ipv4_send` | a destination in the tunnel subnet is handed to WireGuard instead of Ethernet, with the tunnel address as source |
| `net_ipv4_rx` | a packet for the tunnel address is taken only out of the tunnel; a tunnel source on the wire is dropped |
| `net_udp_rx` | UDP on the WireGuard port goes to noisetun |
| `net_poll_rx_only` | runs the fibers and feeds decrypted packets back to `net_ipv4_rx` |
| TCP and UDP checksums, the HTTP `Host` check | use the address the peer reaches us at |

Each is one macro from `wgnet_hooks.inc` under `%ifdef NET_WG`.

## Limits

- **Boot services only.** `wg_start` calls `AllocatePages` and `GetTime`. An image that leaves boot services has to give the blob its memory and the time some other way.
- **Polling.** While the stack does not poll for frames (a long computation between tokens, say), no handshake, keepalive or packet moves.
- **Not from interrupts.** The heap and the fibers take no locks.
- **Needs RDRAND, SSE and the wall clock.** Without RDRAND the tunnel does not start. Without a wall clock it starts, but after a restart the peer refuses the handshake until it forgets the old one.
- **IPv4 only**, one packet per buffer, portable-C ChaCha20-Poly1305. Throughput is not measured.
- **One tunnel subnet.** Routing is by `address=`'s prefix, not by each peer's allowed IPs.
- **UEFI SNP.** Firmware's own network stack shares the NIC and now and then takes a frame first. If that frame is the first handshake reply, the handshake completes at the retry five seconds later.

## License

The files here are part of llm.asm and carry its license (`LICENSE` at the repository root, MITNC-1.0). noisetun is Apache-2.0 and libsodium ISC; the image built from them is subject to all three.

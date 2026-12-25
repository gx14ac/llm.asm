# wgnet: a WireGuard interface for the bare-metal network stack

`bmnet` (the network slice: ARP, IPv4, ICMP, DHCP, TCP and the OpenAI-compatible HTTP server, with a mock engine) with a second interface under its IPv4 layer: a WireGuard tunnel. Peers that hold a key reach the API at the tunnel address; with `NET_WG_ONLY` nobody else reaches it at all.

WireGuard is [noisetun](https://github.com/runetale/noisetun), in C, built with no operating system and no C library (`WG_PLATFORM_BARE`). It is linked with `wgnet.c` into a position-independent blob that the image carries, loads and relocates. Its threads are fibers on the stack's one thread, so the tunnel moves only when the stack polls for frames.

## Build

```sh
# from 00-engine/baremetal
make bmnet-wg WGNET_NOISETUN=<noisetun tree> WGNET_SODIUM=<libsodium 1.0.20 source tree>
                                              # build/bmnet-wg/BOOTX64.EFI
make bmnet-wg ... WGNET_DEFS=-DNET_WG_ONLY    # TCP through the tunnel only
```

Needs `nasm` and `zig` (the blob's cross compiler; `WGNET_CC`, `WGNET_AR` and `WGNET_OBJCOPY` select another). An image built without `-DNET_WG` is byte for byte the upstream `bmnet`.

## Configuration

The image reads `\EFI\NET\WG.CONF` from the volume it boots from (under 4096 bytes). The image itself holds no key and is the same for every node. Without the file, or with one it cannot use, it says so on the console and runs with the tunnel off.

The file is a UAPI "set" body, as `wg(8)` sends it (keys in hex), plus a few lines of its own:

```
address=10.77.0.2/24                  # tunnel address; this subnet is routed into the tunnel
private_key=<64 hex digits>
listen_port=51820
public_key=<the peer's, 64 hex digits>
endpoint=192.168.1.10:51820
allowed_ip=10.77.0.1/32
persistent_keepalive_interval=25
control_peer=10.77.0.1                # optional: see "Control"
control_port=51821                    # optional: the default
log=verbose                           # optional: noisetun's log on the console
```

The file holds the private key in the clear, so keep the boot volume as you would keep the key. The copy in memory is cleared once the device is configured.

## Control

With `control_peer=`, the peer that owns that tunnel address may change the device's peers while it runs. It sends one UDP datagram to the tunnel address, port `control_port`, holding a request of the same protocol:

```
set=1\n<key=value lines>\n\n     ->  errno=0\n\n
get=1\n\n                        ->  <key=value lines>errno=0\n\n
```

So a node starts knowing one peer, and that peer (a machine running a full mesh client, say) adds and removes the others. The request comes through the tunnel: WireGuard has already checked that the sender is the peer whose allowed IPs hold that address. Requests from any other peer get no answer.

- `private_key`, `listen_port` and `fwmark` cannot be set (`errno=-1`), and `get` leaves the private key out.
- A request and its answer are one datagram each. State that does not fit comes back cut, with `errno=-90`; a lost datagram is the sender's to repeat.
- Changes last until the next start: nothing is written back to the file.
- A `set` that removes the control peer is carried out, and the device then cannot be changed until the next start.

## Test

```sh
make bmnet-wg-test WGNET_NOISETUN=... WGNET_SODIUM=... \
                   WGNET_NOISETUN_LIB=<a hosted noisetun build's libwireguard.a>
```

Boots the image in QEMU/OVMF with new keys and runs `tests/wg_peer` on the host as the other end: a WireGuard peer in one process, with no TUN device and no privileges. It checks the handshake, an ICMP echo and `GET /v1/models` over TCP, all at the tunnel address; then, as the control peer, that it can read the state, cannot set the private key, and can add a second peer that handshakes and pings from its own address, gets no answer to its own control requests, and is removed again; and then that `q` closes the device and resets. Needs `qemu-system-x86_64`, a C compiler, libsodium and libcrypto; no root and no disk-image tools.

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

- **Boot services only.** `wg_start` calls `AllocatePages` and `GetTime`, and reads the file through firmware's file system driver. An image that leaves boot services has to give the blob its memory and the time some other way.
- **Polling.** While the stack does not poll for frames (a long computation between tokens, say), no handshake, keepalive or packet moves.
- **Not from interrupts.** The heap and the fibers take no locks.
- **Needs RDRAND, SSE and the wall clock.** Without RDRAND the tunnel does not start. Without a wall clock it starts, but after a restart the peer refuses the handshake until it forgets the old one.
- **IPv4 only**, one packet per buffer, portable-C ChaCha20-Poly1305. Throughput is not measured.
- **One tunnel subnet.** Routing is by `address=`'s prefix, not by each peer's allowed IPs: a peer added with allowed IPs outside it is not reachable.
- **The control peer is trusted completely** within what `set` allows: it decides who else may reach the node.
- **UEFI SNP.** Firmware's own network stack shares the NIC and now and then takes a frame first. If that frame is the first handshake reply, the handshake completes at the retry five seconds later.

## License

The files here are part of llm.asm and carry its license (`LICENSE` at the repository root, MITNC-1.0). noisetun is Apache-2.0 and libsodium ISC; the image built from them is subject to all three.

/* wg_peer: the other end of the tunnel, for testing a wgnet image.
 *
 * A WireGuard peer in one process, with no TUN device and no privileges:
 * noisetun on a real UDP socket, and packets built and read here instead of
 * by an operating system's IP stack. It checks that the image under test
 *
 *   1. completes a handshake (the image initiates; this end only listens),
 *   2. answers an ICMP echo sent to its tunnel address,
 *   3. serves HTTP on port 8080 of its tunnel address (GET /v1/models over
 *      a TCP connection made by hand, a few segments long),
 *   4. lets this end, its control peer, read the device's state and change
 *      its peers: a second peer with new keys is added, handshakes from
 *      another socket and pings from 10.77.0.3, and is removed again. A set
 *      of the private key is refused.
 *
 *   wg_peer genconf <guest.conf> <peer.state> [<udp port>]
 *       New keys for both ends. Writes the image's wg.conf (it holds the
 *       image's private key) and this program's state.
 *   wg_peer run <peer.state> [<seconds to wait for the handshake> [<token>]]
 *       Exit status 0 if all three checks pass. <token> is the bearer
 *       token the image prints on its console ("NET: Bearer ...").
 *
 * Addresses: the image is 10.77.0.2/24, this end 10.77.0.1, and the image
 * reaches this end at 10.0.2.2 (the host, as QEMU's user network shows it).
 * The second peer reaches the image at 127.0.0.1:51820, which QEMU must
 * forward to the guest's UDP port 51820.
 *
 * Builds against a hosted noisetun (libwireguard.a) and libsodium.
 */

#include "bind/wg_bind_std.h"
#include "tun/wg_tun_channel.h"
#include "wireguard.h"

#include <arpa/inet.h>
#include <sodium.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define GUEST_IP 0x0a4d0002u /* 10.77.0.2 */
#define PEER_IP  0x0a4d0001u /* 10.77.0.1 */
#define PEER2_IP 0x0a4d0003u /* 10.77.0.3 */
#define HTTP_PORT 8080
#define OUR_PORT  40000
#define CTL_PORT  51821

/* The end that packets are sent from and read at: its TUN and address. */
static wg_channel_tun_t *g_tun;
static uint32_t g_self = PEER_IP;

static void log_line(void *ctx, wg_log_level_t level, const char *fmt, ...)
{
    (void)ctx;
    if (level < WG_LOG_ERROR && !getenv("WG_PEER_VERBOSE"))
        return;
    va_list ap;
    va_start(ap, fmt);
    fprintf(stderr, "  [wg] ");
    vfprintf(stderr, fmt, ap);
    fprintf(stderr, "\n");
    va_end(ap);
}

/* ────────────────────────────────────────
 * Packets
 * ──────────────────────────────────────── */

static uint32_t sum16(const uint8_t *p, size_t n, uint32_t acc)
{
    for (size_t i = 0; i + 1 < n; i += 2)
        acc += (uint32_t)p[i] << 8 | p[i + 1];
    if (n & 1)
        acc += (uint32_t)p[n - 1] << 8;
    return acc;
}

static uint16_t fold(uint32_t acc)
{
    while (acc >> 16)
        acc = (acc & 0xffff) + (acc >> 16);
    return (uint16_t)~acc;
}

static void put16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

static void put32(uint8_t *p, uint32_t v)
{
    put16(p, (uint16_t)(v >> 16));
    put16(p + 2, (uint16_t)v);
}

static uint32_t get32(const uint8_t *p)
{
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}

/* Fills in the IPv4 header in front of a payload of n bytes at pkt + 20. */
static size_t ip_finish(uint8_t *pkt, uint8_t proto, size_t n)
{
    static uint16_t id = 1;
    memset(pkt, 0, 20);
    pkt[0] = 0x45;
    put16(pkt + 2, (uint16_t)(20 + n));
    put16(pkt + 4, id++);
    pkt[8] = 64;
    pkt[9] = proto;
    put32(pkt + 12, g_self);
    put32(pkt + 16, GUEST_IP);
    put16(pkt + 10, fold(sum16(pkt, 20, 0)));
    return 20 + n;
}

static void send_ip(const uint8_t *pkt, size_t len)
{
    if (wg_channel_tun_send(g_tun, pkt, len) != WG_OK) {
        fprintf(stderr, "tun send failed\n");
        exit(1);
    }
}

/* The next packet from the image for protocol proto, or NULL at the
 * deadline. The caller frees it. */
static uint8_t *recv_ip(uint8_t proto, size_t *len, time_t deadline)
{
    for (;;) {
        time_t now = time(NULL);
        if (now >= deadline)
            return NULL;
        uint8_t *pkt = NULL;
        wg_error_t err = wg_channel_tun_recv_timeout(g_tun, &pkt, len, 500);
        if (err != WG_OK)
            continue;
        if (*len >= 20 && (pkt[0] >> 4) == 4 && pkt[9] == proto &&
            get32(pkt + 12) == GUEST_IP && get32(pkt + 16) == g_self)
            return pkt;
        free(pkt);
    }
}

/* ────────────────────────────────────────
 * Checks
 * ──────────────────────────────────────── */

static bool check_ping(const char *who)
{
    uint8_t pkt[64];
    uint8_t *icmp = pkt + 20;
    static const char data[] = "wgnet-ping-0123456789";
    size_t n = 8 + sizeof(data);

    memset(icmp, 0, 8);
    icmp[0] = 8;
    put16(icmp + 4, 0x7711);
    put16(icmp + 6, 1);
    memcpy(icmp + 8, data, sizeof(data));
    put16(icmp + 2, fold(sum16(icmp, n, 0)));
    send_ip(pkt, ip_finish(pkt, 1, n));

    size_t len;
    uint8_t *r = recv_ip(1, &len, time(NULL) + 10);
    if (!r) {
        printf("FAIL ping: no reply\n");
        return false;
    }
    bool ok = len == 20 + n && r[20] == 0 && memcmp(r + 24, icmp + 4, n - 4) == 0 &&
              fold(sum16(r + 20, len - 20, 0)) == 0;
    free(r);
    printf("%s ping%s: echo reply from 10.77.0.2 through the tunnel\n", ok ? "PASS" : "FAIL",
           who);
    return ok;
}

static void send_tcp(uint32_t seq, uint32_t ack, uint8_t flags, const void *data, size_t n)
{
    uint8_t pkt[1500];
    uint8_t *tcp = pkt + 20;
    uint8_t pseudo[12];

    if (getenv("WG_PEER_TRACE"))
        fprintf(stderr, "  tx seq=%u ack=%u flags=%02x len=%zu\n", seq, ack, flags, n);

    memset(tcp, 0, 20);
    put16(tcp, OUR_PORT);
    put16(tcp + 2, HTTP_PORT);
    put32(tcp + 4, seq);
    put32(tcp + 8, ack);
    tcp[12] = 5 << 4;
    tcp[13] = flags;
    put16(tcp + 14, 65535);
    if (n)
        memcpy(tcp + 20, data, n);
    put32(pseudo, g_self);
    put32(pseudo + 4, GUEST_IP);
    pseudo[8] = 0;
    pseudo[9] = 6;
    put16(pseudo + 10, (uint16_t)(20 + n));
    put16(tcp + 16, fold(sum16(tcp, 20 + n, sum16(pseudo, 12, 0))));
    send_ip(pkt, ip_finish(pkt, 6, 20 + n));
}

#define TCP_FIN 0x01
#define TCP_SYN 0x02
#define TCP_RST 0x04
#define TCP_PSH 0x08
#define TCP_ACK 0x10

static bool check_http(const char *token)
{
    char req[512];
    int req_len = snprintf(req, sizeof(req),
                           "GET /v1/models HTTP/1.1\r\nHost: 10.77.0.2:8080\r\n"
                           "%s%s%sConnection: close\r\n\r\n",
                           token ? "Authorization: Bearer " : "", token ? token : "",
                           token ? "\r\n" : "");
    static char body[65536];
    size_t got = 0;
    uint32_t seq = 0x1000, rcv = 0;
    bool open = false, done = false;
    time_t deadline = time(NULL) + 20;

    send_tcp(seq, 0, TCP_SYN, NULL, 0);
    while (!done) {
        size_t len;
        uint8_t *r = recv_ip(6, &len, deadline);
        if (!r)
            break;
        size_t ihl = (size_t)(r[0] & 15) * 4;
        uint8_t *tcp = r + ihl;
        size_t total = (size_t)r[2] << 8 | r[3];
        if (total > len || total < ihl + 20) {
            free(r);
            continue;
        }
        size_t off = (size_t)(tcp[12] >> 4) * 4;
        size_t n = total - ihl - off;
        uint8_t flags = tcp[13];
        uint32_t their_seq = get32(tcp + 4);
        uint8_t pseudo[12];
        put32(pseudo, GUEST_IP);
        put32(pseudo + 4, g_self);
        pseudo[8] = 0;
        pseudo[9] = 6;
        put16(pseudo + 10, (uint16_t)(total - ihl));
        bool sum_ok = fold(sum16(tcp, total - ihl, sum16(pseudo, 12, 0))) == 0;

        if (!sum_ok || (tcp[0] << 8 | tcp[1]) != HTTP_PORT ||
            (tcp[2] << 8 | tcp[3]) != OUR_PORT) {
            free(r);
            continue;
        }
        if (getenv("WG_PEER_TRACE"))
            fprintf(stderr, "  rx seq=%u ack=%u flags=%02x len=%zu (expect seq %u)\n", their_seq,
                    get32(tcp + 8), flags, n, rcv);
        if (flags & TCP_RST) {
            printf("FAIL http: connection reset\n");
            free(r);
            return false;
        }
        if (!open) {
            if ((flags & (TCP_SYN | TCP_ACK)) == (TCP_SYN | TCP_ACK)) {
                open = true;
                seq++;
                rcv = their_seq + 1;
                send_tcp(seq, rcv, TCP_ACK | TCP_PSH, req, (size_t)req_len);
                seq += (uint32_t)req_len;
            }
            free(r);
            continue;
        }
        if (their_seq == rcv) {
            if (n && got + n < sizeof(body)) {
                memcpy(body + got, tcp + off, n);
                got += n;
            }
            rcv += (uint32_t)n;
            if (flags & TCP_FIN) {
                rcv++;
                done = true;
            }
        }
        if (n || (flags & TCP_FIN))
            send_tcp(seq, rcv, done ? TCP_ACK | TCP_FIN : TCP_ACK, NULL, 0);
        free(r);
    }

    body[got] = '\0';
    bool ok = done && strncmp(body, "HTTP/1.1 200", 12) == 0 && strstr(body, "\"data\"");
    printf("%s http: GET /v1/models at 10.77.0.2:8080 through the tunnel, %zu bytes%s\n",
           ok ? "PASS" : "FAIL", got, done ? "" : ", connection not closed");
    if (!ok && got)
        printf("---\n%.400s\n---\n", body);
    return ok;
}

/* One control request and its answer (NUL-terminated in reply). Repeats
 * the request if no answer comes: a datagram may be lost. */
static bool control(const char *request, char *reply, size_t cap)
{
    static uint16_t port = 41000;
    size_t n = strlen(request);

    for (int attempt = 0; attempt < 3; attempt++) {
        uint8_t pkt[1500];
        uint8_t *udp = pkt + 20;
        uint8_t pseudo[12];

        port++;
        put16(udp, port);
        put16(udp + 2, CTL_PORT);
        put16(udp + 4, (uint16_t)(8 + n));
        put16(udp + 6, 0);
        memcpy(udp + 8, request, n);
        put32(pseudo, g_self);
        put32(pseudo + 4, GUEST_IP);
        pseudo[8] = 0;
        pseudo[9] = 17;
        put16(pseudo + 10, (uint16_t)(8 + n));
        put16(udp + 6, fold(sum16(udp, 8 + n, sum16(pseudo, 12, 0))));
        send_ip(pkt, ip_finish(pkt, 17, 8 + n));

        for (time_t deadline = time(NULL) + 4;;) {
            size_t len;
            uint8_t *r = recv_ip(17, &len, deadline);
            if (!r)
                break;
            size_t ihl = (size_t)(r[0] & 15) * 4;
            uint8_t *u = r + ihl;
            size_t ulen = (size_t)u[4] << 8 | u[5];
            bool ours = len >= ihl + 8 && ulen >= 8 && ihl + ulen <= len &&
                        (u[0] << 8 | u[1]) == CTL_PORT && (u[2] << 8 | u[3]) == port;
            if (ours && ulen - 8 < cap) {
                memcpy(reply, u + 8, ulen - 8);
                reply[ulen - 8] = '\0';
                free(r);
                return true;
            }
            free(r);
        }
    }
    reply[0] = '\0';
    return false;
}

static void hex32(char out[65], const uint8_t in[32]);
static void log_line(void *ctx, wg_log_level_t level, const char *fmt, ...);

/* guest_pub: the image's public key in hex. */
static bool check_control(const char *guest_pub)
{
    char reply[2048], req[512], pub2[65], sec2[65];
    uint8_t sk[32], pk[32];
    bool ok = true;

    /* Read the state: our own key is listed, the private key is not. */
    bool got = control("get=1\n\n", reply, sizeof(reply));
    bool pass = got && strstr(reply, "errno=0\n") && strstr(reply, "allowed_ip=10.77.0.1/32") &&
                !strstr(reply, "private_key");
    printf("%s control get: the device's state, without its private key\n",
           pass ? "PASS" : "FAIL");
    ok = ok && pass;

    /* What may not be set from outside. */
    got = control("set=1\nprivate_key="
                  "0000000000000000000000000000000000000000000000000000000000000001\n\n",
                  reply, sizeof(reply));
    pass = got && strcmp(reply, "errno=-1\n\n") == 0;
    printf("%s control set private_key: refused (%s)\n", pass ? "PASS" : "FAIL",
           got ? strtok(reply, "\n") : "no answer");
    ok = ok && pass;

    /* A second peer, with keys the image has never seen. */
    crypto_box_keypair(pk, sk);
    hex32(pub2, pk);
    hex32(sec2, sk);
    snprintf(req, sizeof(req), "set=1\npublic_key=%s\nallowed_ip=10.77.0.3/32\n\n", pub2);
    got = control(req, reply, sizeof(reply));
    pass = got && strcmp(reply, "errno=0\n\n") == 0;
    printf("%s control set: second peer added\n", pass ? "PASS" : "FAIL");
    ok = ok && pass;
    if (!pass)
        return false;

    /* It connects from its own socket and pings from its own address. */
    wg_channel_tun_t *tun1 = g_tun, *tun2;
    wg_std_bind_t *bind2;
    wg_device_t *dev2;
    char cfg[512];
    int n = snprintf(cfg, sizeof(cfg),
                     "private_key=%s\npublic_key=%s\nendpoint=127.0.0.1:51820\n"
                     "allowed_ip=10.77.0.2/32\npersistent_keepalive_interval=1\n",
                     sec2, guest_pub);
    if (wg_channel_tun_create(&tun2, WG_DEFAULT_MTU) != WG_OK ||
        wg_std_bind_new(&bind2) != WG_OK)
        return false;
    wg_tun_ops_t tun_ops = wg_channel_tun_ops(tun2);
    wg_bind_ops_t bind_ops = wg_std_bind_ops(bind2);
    wg_logger_t logger = {.log = log_line};
    if (wg_device_new(&dev2, &tun_ops, &bind_ops, &logger) != WG_OK ||
        wg_uapi_set(dev2, cfg, (size_t)n) != WG_OK || wg_device_up(dev2) != WG_OK) {
        printf("FAIL second peer: could not start its device\n");
        return false;
    }
    bool shook = false;
    for (time_t end = time(NULL) + 30; time(NULL) < end && !shook;) {
        wg_peer_stats_t st[4];
        size_t count = 4;
        if (wg_device_get_peer_stats(dev2, st, &count) == WG_OK && count > 0 &&
            st[0].last_handshake_sec > 0)
            shook = true;
        else
            usleep(200000);
    }
    printf("%s second peer: handshake\n", shook ? "PASS" : "FAIL");
    g_tun = tun2;
    g_self = PEER2_IP;
    pass = shook && check_ping(" from the second peer (10.77.0.3)");
    /* It is a peer, but not the control peer: its requests get no answer. */
    bool answered = shook && control("get=1\n\n", reply, sizeof(reply));
    printf("%s control from the second peer: %s\n", shook && !answered ? "PASS" : "FAIL",
           answered ? "answered" : "no answer");
    pass = pass && !answered;
    g_tun = tun1;
    g_self = PEER_IP;
    ok = ok && pass;
    wg_device_close(dev2);

    /* And is removed again. */
    snprintf(req, sizeof(req), "set=1\npublic_key=%s\nremove=true\n\n", pub2);
    got = control(req, reply, sizeof(reply));
    pass = got && strcmp(reply, "errno=0\n\n") == 0;
    got = control("get=1\n\n", reply, sizeof(reply));
    pass = pass && got && strstr(reply, "errno=0\n") && !strstr(reply, pub2);
    printf("%s control set: second peer removed\n", pass ? "PASS" : "FAIL");
    return ok && pass;
}

/* ────────────────────────────────────────
 * Commands
 * ──────────────────────────────────────── */

static void hex32(char out[65], const uint8_t in[32])
{
    sodium_bin2hex(out, 65, in, 32);
}

static int genconf(const char *conf_path, const char *state_path, int port)
{
    uint8_t gsk[32], gpk[32], psk[32], ppk[32];
    char a[65], b[65];

    crypto_box_keypair(gpk, gsk);
    crypto_box_keypair(ppk, psk);

    FILE *f = fopen(conf_path, "w");
    if (!f)
        return 1;
    hex32(a, gsk);
    hex32(b, ppk);
    fprintf(f,
            "# wgnet test configuration; written by wg_peer genconf\n"
            "address=10.77.0.2/24\n"
            "control_peer=10.77.0.1\n"
            "private_key=%s\n"
            "listen_port=51820\n"
            "public_key=%s\n"
            "endpoint=10.0.2.2:%d\n"
            "allowed_ip=10.77.0.1/32\n"
            "persistent_keepalive_interval=2\n",
            a, b, port);
    fclose(f);

    f = fopen(state_path, "w");
    if (!f)
        return 1;
    hex32(a, psk);
    hex32(b, gpk);
    fprintf(f, "private_key=%s\nlisten_port=%d\npublic_key=%s\nallowed_ip=10.77.0.2/32\n", a,
            port, b);
    fclose(f);
    return 0;
}

static int run(const char *state_path, int wait_s, const char *token)
{
    static char cfg[1024];
    FILE *f = fopen(state_path, "r");
    if (!f) {
        perror(state_path);
        return 1;
    }
    size_t n = fread(cfg, 1, sizeof(cfg) - 1, f);
    fclose(f);

    wg_std_bind_t *bind;
    wg_device_t *dev;
    if (wg_channel_tun_create(&g_tun, WG_DEFAULT_MTU) != WG_OK ||
        wg_std_bind_new(&bind) != WG_OK)
        return 1;
    wg_tun_ops_t tun_ops = wg_channel_tun_ops(g_tun);
    wg_bind_ops_t bind_ops = wg_std_bind_ops(bind);
    wg_logger_t logger = {.log = log_line};
    if (wg_device_new(&dev, &tun_ops, &bind_ops, &logger) != WG_OK ||
        wg_uapi_set(dev, cfg, n) != WG_OK || wg_device_up(dev) != WG_OK) {
        fprintf(stderr, "could not start the device\n");
        return 1;
    }

    printf("waiting for the image to handshake (up to %d s)\n", wait_s);
    fflush(stdout);
    bool shook = false;
    for (time_t end = time(NULL) + wait_s; time(NULL) < end && !shook;) {
        wg_peer_stats_t st[4];
        size_t count = 4;
        if (wg_device_get_peer_stats(dev, st, &count) == WG_OK && count > 0 &&
            st[0].last_handshake_sec > 0)
            shook = true;
        else
            usleep(200000);
    }
    printf("%s handshake\n", shook ? "PASS" : "FAIL");
    char guest_pub[65] = "";
    const char *pk = strstr(cfg, "public_key=");
    if (pk)
        snprintf(guest_pub, sizeof(guest_pub), "%.64s", pk + 11);

    bool ok = shook && check_ping("");
    ok = ok && check_http(token);
    ok = ok && check_control(guest_pub);
    fflush(stdout);
    wg_device_close(dev);
    return ok ? 0 : 1;
}

int main(int argc, char **argv)
{
    if (sodium_init() < 0)
        return 1;
    if (argc >= 4 && strcmp(argv[1], "genconf") == 0)
        return genconf(argv[2], argv[3], argc > 4 ? atoi(argv[4]) : 51821);
    if (argc >= 3 && strcmp(argv[1], "run") == 0)
        return run(argv[2], argc > 3 ? atoi(argv[3]) : 120, argc > 4 ? argv[4] : NULL);
    fprintf(stderr, "usage: %s genconf <guest.conf> <peer.state> [<udp port>]\n"
                    "       %s run <peer.state> [<seconds> [<token>]]\n",
            argv[0], argv[0]);
    return 2;
}

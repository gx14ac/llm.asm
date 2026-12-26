/* wgnet: a WireGuard interface for the bare-metal network stack.
 *
 * This is the C side. It is linked with noisetun's WG_PLATFORM_BARE archive
 * (no operating system, no C library) into one position-independent blob
 * that kernel/wgnet/wgnet.inc loads, relocates and calls. The assembly
 * stack and this file meet in three packet queues and nothing else:
 *
 *   udp_in   UDP payloads that arrived on the WireGuard port   -> bind recv
 *   ip_out   IP packets the stack routed into the tunnel       -> TUN read
 *   ip_in    IP packets WireGuard decrypted                    -> the stack
 *
 * One kind of packet does not reach the stack: a control request, by which
 * one trusted peer changes the device's peers while it runs (see "Control"
 * below).
 *
 * noisetun's threads are fibers (WG_PLATFORM_COOP): they run only inside
 * wgnet_poll(), which the stack calls from its polling loop. Nothing here
 * is safe to call from an interrupt handler.
 */

#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <arpa/inet.h>
#include <netinet/in.h>

#include "wireguard.h"

#include "platform/bare/wg_bare.h"
#include "platform/wg_coop.h"
#include "tun/wg_tun.h"

/* What wgnet.inc hands over, and what it reads back. Offsets are fixed:
 * wgnet.inc names them WGE_*. */
typedef struct wgnet_env {
    void *heap;        /*  0 */
    uint64_t heap_len; /*  8 */
    /* Milliseconds since some fixed point; never goes back. */
    uint64_t (*now_ms)(void); /* 16 */
    /* Writes a NUL-terminated string to the console. */
    void (*puts)(const char *s); /* 24 */
    /* The stack's net_udp_send: addresses in network order, ports in host
     * order, mac 0 for the routed next hop. Returns 1 if queued. */
    int (*udp_send)(uint32_t dst_ip, uint32_t src_port, uint32_t dst_port,
                    const void *payload, uint32_t len, const void *mac); /* 32 */
    const char *conf;  /* 40 */
    uint64_t conf_len; /* 48 */
    /* EFI_TIME as GetTime returned it, or NULL if it failed. */
    const uint8_t *efi_time; /* 56 */
    /* Out: the tunnel address and mask (network order) and the UDP port.
     * The port is set as soon as the configuration is read, so that the
     * stack queues WireGuard packets while the device is still starting,
     * and is 0 again if wgnet_init fails. */
    uint32_t wg_ip;   /* 64 */
    uint32_t wg_mask; /* 68 */
    uint32_t wg_port; /* 72 */
    uint32_t pad;
} wgnet_env_t;

int wgnet_init(wgnet_env_t *env);
void wgnet_poll(void);
void wgnet_udp_in(uint32_t src_ip, uint32_t src_port, const void *data, uint32_t len);
int wgnet_ip_out(const void *pkt, uint32_t len);
uint32_t wgnet_ip_in(void *buf, uint32_t cap);
void wgnet_stop(void);

/* The blob's first bytes: wgnet.inc finds everything through this. The
 * differences are link-time constants, so they need no relocation; the
 * header is the blob's first section, so its label is the blob's start. */
__asm__(".pushsection .wgnet_hdr,\"a\"\n"
        "__wgnet_start:\n"
        "    .ascii \"WGNETBLB\"\n"
        "    .quad __wgnet_file_end - __wgnet_start\n"
        "    .quad __wgnet_end - __wgnet_start\n"
        "    .quad __wgnet_rela_start - __wgnet_start\n"
        "    .quad __wgnet_rela_end - __wgnet_start\n"
        "    .quad wgnet_init - __wgnet_start\n"
        "    .quad wgnet_poll - __wgnet_start\n"
        "    .quad wgnet_udp_in - __wgnet_start\n"
        "    .quad wgnet_ip_out - __wgnet_start\n"
        "    .quad wgnet_ip_in - __wgnet_start\n"
        "    .quad wgnet_stop - __wgnet_start\n"
        ".popsection\n");

/* ────────────────────────────────────────
 * Packet queues
 * ──────────────────────────────────────── */

#define PKT_CAP 1600
#define Q_SLOTS 128 /* a power of two */

typedef struct {
    uint32_t ip; /* udp_in only: source address, network order */
    uint16_t port;
    uint16_t len;
    uint8_t data[PKT_CAP];
} pkt_t;

typedef struct {
    uint32_t head; /* next to take */
    uint32_t tail; /* next to fill */
    uint64_t dropped;
    pkt_t slot[Q_SLOTS];
} pktq_t;

static pktq_t g_udp_in, g_ip_out, g_ip_in;

/* Control requests wait here for wgnet_poll: they were taken out of
 * WireGuard's receive fiber, which must not reconfigure the device it is
 * running in. */
#define CTL_SLOTS 8
static pkt_t g_ctl[CTL_SLOTS];
static uint32_t g_ctl_head, g_ctl_tail;

static bool q_push(pktq_t *q, const void *data, uint32_t len, uint32_t ip, uint16_t port)
{
    if (len == 0 || len > PKT_CAP || q->tail - q->head == Q_SLOTS) {
        q->dropped++;
        return false;
    }
    pkt_t *p = &q->slot[q->tail & (Q_SLOTS - 1)];
    p->ip = ip;
    p->port = port;
    p->len = (uint16_t)len;
    memcpy(p->data, data, len);
    q->tail++;
    return true;
}

static pkt_t *q_peek(pktq_t *q)
{
    return q->tail == q->head ? NULL : &q->slot[q->head & (Q_SLOTS - 1)];
}

/* ────────────────────────────────────────
 * Host hooks for noisetun
 * ──────────────────────────────────────── */

static wgnet_env_t g_env;
static uint64_t g_boot_epoch_ns; /* wall clock at now_ms() == g_boot_ms */
static uint64_t g_boot_ms;
static wg_device_t *g_dev;
static bool g_closed;
static bool g_bring_up; /* wg_device_up is still to be called */
static bool g_verbose;
static uint16_t g_port;
static uint32_t g_ctl_peer;        /* tunnel address of the control peer; 0 = none */
static uint16_t g_ctl_port = 51821; /* UDP port of the control service */

static void say(const char *fmt, ...)
{
    char line[256];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(line, sizeof(line) - 2, fmt, ap);
    va_end(ap);
    if (n < 0)
        return;
    if ((size_t)n > sizeof(line) - 3)
        n = (int)sizeof(line) - 3;
    line[n] = '\r';
    line[n + 1] = '\n';
    line[n + 2] = '\0';
    g_env.puts(line);
}

static uint64_t host_monotonic_ns(void *ctx)
{
    (void)ctx;
    return g_env.now_ms() * 1000000ULL;
}

static uint64_t host_realtime_ns(void *ctx)
{
    (void)ctx;
    return g_boot_epoch_ns + (g_env.now_ms() - g_boot_ms) * 1000000ULL;
}

static void host_fatal(void *ctx, const char *msg)
{
    (void)ctx;
    say("wgnet: fatal: %s", msg ? msg : "?");
    for (;;) /* the stack's watchdog resets the machine */
        __asm__ volatile("pause");
}

static void host_random(void *ctx, void *buf, size_t len)
{
    uint8_t *p = buf;
    while (len) {
        uint64_t v = 0;
        unsigned char ok = 0;
        for (int tries = 0; tries < 32 && !ok; tries++)
            __asm__ volatile("rdrand %0; setc %1" : "=r"(v), "=qm"(ok) : : "cc");
        if (!ok)
            host_fatal(ctx, "RDRAND gives no random bytes");
        size_t n = len < 8 ? len : 8;
        memcpy(p, &v, n);
        p += n;
        len -= n;
    }
}

static bool cpu_has_rdrand(void)
{
    uint32_t a = 1, b, c = 0, d;
    __asm__ volatile("cpuid" : "+a"(a), "=b"(b), "+c"(c), "=d"(d));
    (void)a;
    (void)b;
    (void)d;
    return (c >> 30) & 1;
}

static void host_log(void *ctx, const char *line, size_t len)
{
    (void)ctx;
    say("%.*s", (int)len, line);
}

static void dev_log(void *ctx, wg_log_level_t level, const char *fmt, ...)
{
    (void)ctx;
    if (level < WG_LOG_ERROR && !g_verbose)
        return;
    char line[224];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(line, sizeof(line), fmt, ap);
    va_end(ap);
    say("wg: %s", line);
}

/* Seconds since the Unix epoch for an EFI_TIME, as UTC. */
static uint64_t efi_time_to_epoch(const uint8_t *t)
{
    static const uint16_t before[12] = {0,   31,  59,  90,  120, 151,
                                        181, 212, 243, 273, 304, 334};
    unsigned year = t[0] | (unsigned)t[1] << 8;
    unsigned month = t[2], day = t[3], hour = t[4], minute = t[5], second = t[6];
    int16_t tz = (int16_t)(t[12] | (unsigned)t[13] << 8);

    if (year < 2024 || month < 1 || month > 12 || day < 1 || day > 31)
        return 0;
    uint64_t y = year - 1;
    uint64_t days = y * 365 + y / 4 - y / 100 + y / 400 - 719162;
    days += before[month - 1] + (day - 1);
    bool leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    if (leap && month > 2)
        days++;
    int64_t s = (int64_t)(days * 86400 + hour * 3600 + minute * 60 + second);
    if (tz != 0x7ff && tz >= -1440 && tz <= 1440)
        s += (int64_t)tz * 60; /* UTC = local time + TimeZone */
    return (uint64_t)s;
}

/* ────────────────────────────────────────
 * Control
 *
 * With control_peer= in the configuration, one peer may change the device
 * while it runs: add, change and remove peers. It sends a UDP datagram to
 * the tunnel address, port control_port (51821), holding a request of the
 * cross-platform WireGuard protocol that wg(8) speaks:
 *
 *   set=1\n<key=value lines>\n\n      answered  errno=0\n\n
 *   get=1\n\n                         answered  <key=value lines>errno=0\n\n
 *
 * The request arrives through the tunnel, so WireGuard has already checked
 * that it comes from the peer whose allowed IPs hold the source address:
 * only the peer that owns control_peer's address can send one. A request
 * and its answer are one datagram each; what does not fit is an error
 * (errno=-90), and a lost datagram is the sender's to repeat.
 *
 * Not to be set this way: private_key, listen_port and fwmark (errno=-1).
 * A set that removes the control peer itself is carried out; the device
 * then keeps running with no way to change it until the next start.
 * ──────────────────────────────────────── */

#define CTL_MAX_REPLY 1300 /* fits one tunnel packet (MTU 1420) */

static uint32_t sum16(const uint8_t *p, size_t n, uint32_t acc)
{
    for (size_t i = 0; i + 1 < n; i += 2)
        acc += (uint32_t)p[i] << 8 | p[i + 1];
    if (n & 1)
        acc += (uint32_t)p[n - 1] << 8;
    return acc;
}

static uint16_t fold16(uint32_t acc)
{
    while (acc >> 16)
        acc = (acc & 0xffff) + (acc >> 16);
    return (uint16_t)~acc;
}

static uint32_t udp_pseudo(uint32_t src, uint32_t dst, size_t udp_len)
{
    uint8_t ph[12];
    memcpy(ph, &src, 4);
    memcpy(ph + 4, &dst, 4);
    ph[8] = 0;
    ph[9] = IPPROTO_UDP;
    ph[10] = (uint8_t)(udp_len >> 8);
    ph[11] = (uint8_t)udp_len;
    return sum16(ph, sizeof(ph), 0);
}

/* True if pkt is a control request, which is then queued for wgnet_poll
 * (or dropped, if eight are already waiting). */
static bool ctl_take(const uint8_t *pkt, uint32_t len)
{
    uint32_t src, dst;

    if (!g_ctl_peer || len < 28 || pkt[0] != 0x45 || pkt[9] != IPPROTO_UDP)
        return false;
    if ((pkt[6] & 0x3f) || pkt[7]) /* a fragment */
        return false;
    memcpy(&src, pkt + 12, 4);
    memcpy(&dst, pkt + 16, 4);
    if (dst != g_env.wg_ip || (pkt[22] << 8 | pkt[23]) != g_ctl_port)
        return false;

    /* Ours from here on: it never reaches the stack. */
    size_t total = (size_t)pkt[2] << 8 | pkt[3];
    size_t udp_len = (size_t)pkt[24] << 8 | pkt[25];
    if (src != g_ctl_peer || total > len || udp_len < 8 || udp_len != total - 20)
        return true;
    if ((pkt[26] | pkt[27]) &&
        fold16(sum16(pkt + 20, udp_len, udp_pseudo(src, dst, udp_len))) != 0)
        return true;
    if (g_ctl_tail - g_ctl_head == CTL_SLOTS)
        return true;
    pkt_t *p = &g_ctl[g_ctl_tail++ % CTL_SLOTS];
    p->ip = src;
    p->port = (uint16_t)(pkt[20] << 8 | pkt[21]);
    p->len = (uint16_t)(udp_len - 8);
    memcpy(p->data, pkt + 28, p->len);
    return true;
}

static void ctl_reply(const pkt_t *req, const char *body, size_t n)
{
    uint8_t out[28 + CTL_MAX_REPLY + 16];
    static uint16_t id;

    if (n > CTL_MAX_REPLY + 16)
        return;
    memset(out, 0, 28);
    out[0] = 0x45;
    out[2] = (uint8_t)((28 + n) >> 8);
    out[3] = (uint8_t)(28 + n);
    out[4] = (uint8_t)(++id >> 8);
    out[5] = (uint8_t)id;
    out[6] = 0x40; /* don't fragment */
    out[8] = 64;
    out[9] = IPPROTO_UDP;
    memcpy(out + 12, &g_env.wg_ip, 4);
    memcpy(out + 16, &req->ip, 4);
    uint16_t c = fold16(sum16(out, 20, 0));
    out[10] = (uint8_t)(c >> 8);
    out[11] = (uint8_t)c;
    out[20] = (uint8_t)(g_ctl_port >> 8);
    out[21] = (uint8_t)g_ctl_port;
    out[22] = (uint8_t)(req->port >> 8);
    out[23] = (uint8_t)req->port;
    out[24] = (uint8_t)((8 + n) >> 8);
    out[25] = (uint8_t)(8 + n);
    memcpy(out + 28, body, n);
    c = fold16(sum16(out + 20, 8 + n, udp_pseudo(g_env.wg_ip, req->ip, 8 + n)));
    if (c == 0)
        c = 0xffff;
    out[26] = (uint8_t)(c >> 8);
    out[27] = (uint8_t)c;
    q_push(&g_ip_out, out, (uint32_t)(28 + n), 0, 0);
}

static void ctl_errno(const pkt_t *req, int code)
{
    char line[24];
    int n = snprintf(line, sizeof(line), "errno=%d\n\n", code);
    ctl_reply(req, line, (size_t)n);
}

/* True if the set body names a key that may not be changed from outside. */
static bool ctl_forbidden(const char *body, size_t n)
{
    static const char *const keys[] = {"private_key=", "listen_port=", "fwmark="};

    for (size_t at = 0; at < n;) {
        size_t end = at;
        while (end < n && body[end] != '\n')
            end++;
        for (size_t k = 0; k < sizeof(keys) / sizeof(keys[0]); k++) {
            size_t kl = strlen(keys[k]);
            if (end - at >= kl && memcmp(body + at, keys[k], kl) == 0)
                return true;
        }
        at = end + 1;
    }
    return false;
}

static void ctl_get(const pkt_t *req)
{
    static char state[8192];
    char out[CTL_MAX_REPLY + 16];
    size_t n = sizeof(state) - 1, used = 0;
    int code = 0;

    if (wg_uapi_get(g_dev, state, &n) != WG_OK) {
        ctl_errno(req, -5);
        return;
    }
    for (size_t at = 0; at < n;) {
        size_t end = at;
        while (end < n && state[end] != '\n')
            end++;
        size_t ll = end - at;
        if (ll && !(ll >= 12 && memcmp(state + at, "private_key=", 12) == 0)) {
            if (used + ll + 1 > CTL_MAX_REPLY) {
                code = -90; /* more state than one datagram holds */
                break;
            }
            memcpy(out + used, state + at, ll);
            used += ll;
            out[used++] = '\n';
        }
        at = end + 1;
    }
    for (volatile char *p = state; p < state + sizeof(state); p++)
        *p = 0; /* it held the private key */
    used += (size_t)snprintf(out + used, 16, "errno=%d\n\n", code);
    ctl_reply(req, out, used);
}

/* Carries out the control requests that arrived. From wgnet_poll only. */
static void ctl_run(void)
{
    while (g_ctl_head != g_ctl_tail) {
        pkt_t *req = &g_ctl[g_ctl_head++ % CTL_SLOTS];
        const char *body = (const char *)req->data;
        size_t n = req->len;

        if (n >= 6 && memcmp(body, "get=1\n", 6) == 0) {
            ctl_get(req);
        } else if (n >= 6 && memcmp(body, "set=1\n", 6) == 0) {
            body += 6;
            n -= 6;
            if (ctl_forbidden(body, n)) {
                ctl_errno(req, -1);
                continue;
            }
            wg_error_t err = wg_uapi_set(g_dev, body, n);
            if (err != WG_OK)
                say("wgnet: control set refused (%d)", (int)err);
            ctl_errno(req, err == WG_OK ? 0 : -22);
        } else {
            ctl_errno(req, -22);
        }
    }
}

/* ────────────────────────────────────────
 * TUN and bind
 * ──────────────────────────────────────── */

static int tun_read(void *ctx, uint8_t **bufs, int *sizes, int count, int offset)
{
    (void)ctx;
    if (count < 1)
        return 0;
    pkt_t *p;
    while (!(p = q_peek(&g_ip_out))) {
        if (g_closed)
            return -1;
        wg_coop_yield();
    }
    memcpy(bufs[0] + offset, p->data, p->len);
    sizes[0] = p->len;
    g_ip_out.head++;
    return 1;
}

static int tun_write(void *ctx, uint8_t **bufs, const int *sizes, int count, int offset)
{
    (void)ctx;
    for (int i = 0; i < count; i++) {
        if (!bufs[i] || sizes[i] <= offset)
            continue;
        const uint8_t *pkt = bufs[i] + offset;
        uint32_t len = (uint32_t)(sizes[i] - offset);
        if (ctl_take(pkt, len))
            continue;
        q_push(&g_ip_in, pkt, len, 0, 0);
    }
    return count;
}

static int tun_mtu(void *ctx)
{
    (void)ctx;
    return WG_DEFAULT_MTU;
}

static const char *tun_name(void *ctx)
{
    (void)ctx;
    return "wgnet";
}

static int one(void *ctx)
{
    (void)ctx;
    return 1;
}

static int tun_events(void *ctx)
{
    (void)ctx;
    return WG_TUN_EVENT_UP;
}

static void cancel(void *ctx)
{
    (void)ctx;
    g_closed = true;
}

static int bind_open(void *ctx, uint16_t port)
{
    (void)ctx;
    g_port = port;
    return port;
}

static int bind_send(void *ctx, uint8_t **bufs, int *sizes, int count,
                     const wg_endpoint_t *ep)
{
    (void)ctx;
    if (ep->addr.sa.sa_family != AF_INET)
        return -1; /* the stack is IPv4 only */
    for (int i = 0; i < count; i++) {
        if (!bufs[i] || sizes[i] <= 0)
            continue;
        g_env.udp_send(ep->addr.sa4.sin_addr.s_addr, g_port, ntohs(ep->addr.sa4.sin_port),
                       bufs[i], (uint32_t)sizes[i], NULL);
    }
    return count;
}

static int bind_recv(void *ctx, uint8_t **bufs, int *sizes, int count, wg_endpoint_t *eps)
{
    (void)ctx;
    if (count < 1)
        return 0;
    pkt_t *p;
    while (!(p = q_peek(&g_udp_in))) {
        if (g_closed)
            return -1;
        wg_coop_yield();
    }
    size_t n = p->len;
    if (sizes[0] > 0 && n > (size_t)sizes[0])
        n = (size_t)sizes[0];
    memcpy(bufs[0], p->data, n);
    sizes[0] = (int)n;
    if (eps) {
        memset(&eps[0], 0, sizeof(eps[0]));
        eps[0].addr.sa4.sin_family = AF_INET;
        eps[0].addr.sa4.sin_port = htons(p->port);
        eps[0].addr.sa4.sin_addr.s_addr = p->ip;
    }
    g_udp_in.head++;
    return 1;
}

static int bind_set_mark(void *ctx, uint32_t mark)
{
    (void)ctx;
    (void)mark;
    return 0;
}

static void nothing(void *ctx)
{
    (void)ctx;
}

/* ────────────────────────────────────────
 * Configuration
 *
 * The text is a UAPI "set" body (private_key=, listen_port=, public_key=,
 * endpoint=, allowed_ip=, persistent_keepalive_interval=, keys in hex) with
 * two lines of our own, which are taken out before noisetun sees it:
 *
 *   address=10.77.0.2/24   the tunnel address and the subnet routed to it
 *   control_peer=10.77.0.1 the peer that may change the peers while the
 *                          device runs (see "Control"); none if absent
 *   control_port=51821     the UDP port it sends its requests to
 *   log=verbose            noisetun's verbose log on the console
 *
 * '#' starts a comment line.
 * ──────────────────────────────────────── */

static char g_uapi[4096];

static bool parse_address(const char *v, size_t n, uint32_t *ip, uint32_t *mask)
{
    char text[32];
    unsigned bits = 32;
    size_t i = 0;

    while (i < n && v[i] != '/')
        i++;
    if (i == 0 || i >= sizeof(text))
        return false;
    memcpy(text, v, i);
    text[i] = '\0';
    if (i < n) {
        bits = 0;
        if (++i == n)
            return false;
        for (; i < n; i++) {
            if (v[i] < '0' || v[i] > '9')
                return false;
            bits = bits * 10 + (unsigned)(v[i] - '0');
            if (bits > 32)
                return false;
        }
        if (bits == 0) /* everything, WireGuard's own UDP included */
            return false;
    }
    struct in_addr a;
    if (inet_pton(AF_INET, text, &a) != 1)
        return false;
    *ip = a.s_addr;
    *mask = htonl(0xffffffffu << (32 - bits));
    return true;
}

/* Returns the UAPI text's length, or -1. */
static int parse_conf(const char *conf, size_t len)
{
    size_t out = 0;
    bool have_addr = false, have_port = false;

    for (size_t at = 0; at < len;) {
        size_t end = at;
        while (end < len && conf[end] != '\n')
            end++;
        size_t n = end - at;
        const char *line = conf + at;
        at = end + 1;
        while (n && (line[n - 1] == '\r' || line[n - 1] == ' '))
            n--;
        if (n == 0 || line[0] == '#')
            continue;

        if (n > 8 && memcmp(line, "address=", 8) == 0) {
            if (!parse_address(line + 8, n - 8, &g_env.wg_ip, &g_env.wg_mask))
                return -1;
            have_addr = true;
            continue;
        }
        if (n == 11 && memcmp(line, "log=verbose", 11) == 0) {
            g_verbose = true;
            continue;
        }
        if (n > 13 && memcmp(line, "control_peer=", 13) == 0) {
            uint32_t mask;
            if (!parse_address(line + 13, n - 13, &g_ctl_peer, &mask) || mask != 0xffffffffu)
                return -1;
            continue;
        }
        if (n > 13 && memcmp(line, "control_port=", 13) == 0) {
            unsigned port = 0;
            for (size_t i = 13; i < n; i++) {
                if (line[i] < '0' || line[i] > '9' || port > 6553)
                    return -1;
                port = port * 10 + (unsigned)(line[i] - '0');
            }
            if (port == 0 || port > 65535)
                return -1;
            g_ctl_port = (uint16_t)port;
            continue;
        }
        if (n > 12 && memcmp(line, "listen_port=", 12) == 0) {
            unsigned port = 0;
            for (size_t i = 12; i < n; i++) {
                if (line[i] < '0' || line[i] > '9' || port > 6553)
                    return -1;
                port = port * 10 + (unsigned)(line[i] - '0');
            }
            if (port == 0 || port > 65535)
                return -1;
            g_env.wg_port = port;
            have_port = true;
        }
        if (out + n + 2 > sizeof(g_uapi))
            return -1;
        memcpy(g_uapi + out, line, n);
        out += n;
        g_uapi[out++] = '\n';
    }
    g_uapi[out] = '\0';
    return have_addr && have_port ? (int)out : -1;
}

/* ────────────────────────────────────────
 * Entry points (called from wgnet.inc)
 * ──────────────────────────────────────── */

int wgnet_init(wgnet_env_t *env)
{
    g_env = *env;

    if (!cpu_has_rdrand()) {
        say("wgnet: this CPU has no RDRAND; not starting");
        return -1;
    }

    g_boot_ms = g_env.now_ms();
    uint64_t epoch = g_env.efi_time ? efi_time_to_epoch(g_env.efi_time) : 0;
    if (epoch == 0) {
        /* Handshakes still work until the first restart; after it the
         * peer refuses this key until it forgets the old timestamps. */
        say("wgnet: no wall clock from firmware; a restart will need the peer reset");
        epoch = 1;
    }
    g_boot_epoch_ns = epoch * 1000000000ULL;

    wg_bare_host_t host = {
        .heap = g_env.heap,
        .heap_len = g_env.heap_len,
        .monotonic_ns = host_monotonic_ns,
        .realtime_ns = host_realtime_ns,
        .random = host_random,
        .log = host_log,
        .fatal = host_fatal,
    };
    if (wg_bare_init(&host) != 0) {
        say("wgnet: wg_bare_init failed");
        return -1;
    }
    /* Computes the handshake's starting hash and chaining key. Without it
     * they are zero: two such ends still agree with each other, and with no
     * other WireGuard. */
    if (wg_init() != WG_OK) {
        say("wgnet: wg_init failed");
        return -1;
    }

    int uapi_len = parse_conf(g_env.conf, g_env.conf_len);
    if (uapi_len < 0) {
        say("wgnet: bad configuration (address= and listen_port= are required)");
        return -1;
    }
    if (g_ctl_peer && ((g_ctl_peer ^ g_env.wg_ip) & g_env.wg_mask)) {
        say("wgnet: control_peer is not in the tunnel's subnet");
        return -1;
    }
    env->wg_port = g_env.wg_port;

    wg_tun_ops_t tun = {
        .read = tun_read,
        .write = tun_write,
        .mtu = tun_mtu,
        .name = tun_name,
        .batch_size = one,
        .events = tun_events,
        .close = nothing,
        .cancel = cancel,
        .ctx = &g_ip_out, /* unused, but noisetun takes NULL for "no TUN" */
    };
    wg_bind_ops_t bind = {
        .open = bind_open,
        .close = nothing,
        .send = bind_send,
        .recv = bind_recv,
        .set_mark = bind_set_mark,
        .batch_size = one,
        .cancel = cancel,
        .ctx = &g_udp_in,
    };
    wg_logger_t logger = {.log = dev_log};
    const char *what = "wg_device_new";

    wg_error_t err = wg_device_new(&g_dev, &tun, &bind, &logger);
    if (err == WG_OK) {
        what = "the configuration";
        err = wg_uapi_set(g_dev, g_uapi, (size_t)uapi_len);
    }
    for (volatile char *p = g_uapi; p < g_uapi + sizeof(g_uapi); p++)
        *p = 0; /* it held the private key */
    if (err != WG_OK) {
        say("wgnet: %s failed (%d)", what, (int)err);
        wgnet_stop();
        env->wg_port = 0;
        return -1;
    }

    /* The device comes up at the first wgnet_poll, not here: it starts a
     * handshake at once, and the reply must find the stack polling. Where
     * firmware still owns the NIC (UEFI SNP), a frame that arrives while
     * the caller is busy elsewhere can be taken by firmware's own stack. */
    g_bring_up = true;
    env->wg_ip = g_env.wg_ip;
    env->wg_mask = g_env.wg_mask;
    say("wgnet: configured%s, heap %lu KiB in use", g_ctl_peer ? ", control peer set" : "",
        (unsigned long)(wg_bare_heap_used() >> 10));
    return 0;
}

/* Lets every fiber run until it waits again. Twice: a packet that one
 * fiber hands to the next is then carried through in one call. */
void wgnet_poll(void)
{
    if (g_bring_up) {
        g_bring_up = false;
        wg_error_t err = wg_device_up(g_dev);
        if (err != WG_OK)
            say("wgnet: wg_device_up failed (%d); the tunnel stays down", (int)err);
    }
    ctl_run();
    wg_coop_yield();
    wg_coop_yield();
}

void wgnet_udp_in(uint32_t src_ip, uint32_t src_port, const void *data, uint32_t len)
{
    q_push(&g_udp_in, data, len, src_ip, (uint16_t)src_port);
}

int wgnet_ip_out(const void *pkt, uint32_t len)
{
    return q_push(&g_ip_out, pkt, len, 0, 0);
}

uint32_t wgnet_ip_in(void *buf, uint32_t cap)
{
    for (pkt_t *p; (p = q_peek(&g_ip_in));) {
        uint32_t n = p->len;
        g_ip_in.head++;
        if (n > cap)
            continue;
        memcpy(buf, p->data, n);
        return n;
    }
    return 0;
}

void wgnet_stop(void)
{
    if (g_dev) {
        wg_device_close(g_dev);
        g_dev = NULL;
    }
}

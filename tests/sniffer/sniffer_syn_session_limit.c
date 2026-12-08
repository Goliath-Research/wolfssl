/* Sniffer SYN session limit tests.
 *
 * These tests exercise ssl_DecodePacket / ssl_DecodePacketWithSessionInfo,
 * the public entry points that feed a captured IP/TCP packet into session
 * tracking. They fail while every bare TCP SYN to a watched server allocates
 * a new session (and its two TLS objects) that is kept until the idle
 * timeout, including a retransmission of the same 4-tuple, with no cap on
 * how many such sessions may exist.
 *
 * They pass once:
 *   - a repeated SYN for an existing 4-tuple reuses that session, and
 *   - the sniffer retains at most SNIFFER_MAX_RETAINED_SESSIONS sessions
 *     created from SYNs.
 *
 * Fresh sessions must survive ssl_RemoveStaleSessions(); the periodic stale
 * sweep is not a substitute for the cap, because a new SYN is not idle.
 *
 * Build and run (out of tree), from the repository root:
 *
 *   ./autogen.sh
 *   mkdir -p build-sniffer && cd build-sniffer
 *   ../configure --enable-sniffer --disable-examples \
 *       --disable-crypttests --enable-static --disable-shared
 *   make -j
 *   cc -O2 -Wall -Wextra -o sniffer_syn_session_limit \
 *       ../tests/sniffer/sniffer_syn_session_limit.c \
 *       -I. -I.. src/.libs/libwolfssl.a -lpthread -lm
 *   cd .. && ./build-sniffer/sniffer_syn_session_limit
 *
 * The program returns 1 while the uncapped allocation is present. It is not
 * wired into the default unit suite because the sniffer is a non-default
 * build. Pass the test key path as argv[1] if not running from the
 * repository root (the default is certs/server-key.pem).
 *
 * Not built or invoked here, and therefore not executed by this file:
 *   ssl_DecodePacketWithChain, ssl_DecodePacketWithChainSessionInfoStoreData
 *   (WOLFSSL_SNIFFER_CHAIN_INPUT), ssl_DecodePacketWithSessionInfoStoreData
 *   (WOLFSSL_SNIFFER_STORE_DATA_CB), ssl_DecodePacketAsync
 *   (WOLFSSL_ASYNC_CRYPT), and the WOLFSSL_SNIFFER_WATCH build. Each of
 *   those calls ssl_DecodePacketInternal(), the same function these tests
 *   run. IPv4 and IPv6 both go through CheckSession() / CreateSession().
 */

#include <wolfssl/options.h>

#include <wolfssl/ssl.h>
#include <wolfssl/sniffer.h>
#include <wolfssl/sniffer_error.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <arpa/inet.h>
#include <netinet/in.h>

/* Hard maximum this test requires. Above this, a burst of SYNs retains
 * enough TLS objects to exhaust the sniffer process. */
#define SNIFFER_MAX_RETAINED_SESSIONS 1024

/* Enough distinct 4-tuples to pass the cap when it is missing. */
#define UNIQUE_FLOOD 2048

/* Retransmits of one 4-tuple. Kept below the cap so a cap alone does not
 * hide a missing lookup. */
#define DUP_FLOOD 64

/* A real session is a SnifferSession plus two wolfSSL objects. */
#define MIN_SESSION_BYTES 8192

#define IPV4_PKT_LEN 40
#define IPV6_PKT_LEN 60

static unsigned long long g_outstanding;
static unsigned long long g_allocs;
static unsigned long long g_frees;

#define ALLOC_MAGIC 0xA11C0001u

typedef struct AllocHdr {
    unsigned int magic;
    unsigned int pad;
    size_t size;
} AllocHdr;

static void *test_malloc(size_t size)
{
    AllocHdr *hdr = (AllocHdr *)malloc(sizeof(AllocHdr) + size);
    if (hdr == NULL)
        return NULL;
    hdr->magic = ALLOC_MAGIC;
    hdr->pad = 0;
    hdr->size = size;
    g_outstanding += (unsigned long long)size;
    g_allocs++;
    return (void *)(hdr + 1);
}

static void test_free(void *ptr)
{
    AllocHdr *hdr;
    if (ptr == NULL)
        return;
    hdr = ((AllocHdr *)ptr) - 1;
    if (hdr->magic != ALLOC_MAGIC) {
        free(ptr);
        return;
    }
    if (g_outstanding >= (unsigned long long)hdr->size)
        g_outstanding -= (unsigned long long)hdr->size;
    hdr->magic = 0;
    g_frees++;
    free(hdr);
}

static void *test_realloc(void *ptr, size_t size)
{
    AllocHdr *hdr;
    void *fresh;
    size_t copy;

    if (ptr == NULL)
        return test_malloc(size);
    hdr = ((AllocHdr *)ptr) - 1;
    if (hdr->magic != ALLOC_MAGIC)
        return realloc(ptr, size);
    fresh = test_malloc(size);
    if (fresh == NULL)
        return NULL;
    copy = hdr->size < size ? hdr->size : size;
    if (copy > 0)
        memcpy(fresh, ptr, copy);
    test_free(ptr);
    return fresh;
}

static int g_failures;

static void expect_true(int cond, const char *name)
{
    if (cond) {
        printf("PASS: %s\n", name);
    }
    else {
        fprintf(stderr, "FAIL: %s\n", name);
        g_failures++;
    }
}

static int install_allocators(void)
{
    if (wolfSSL_SetAllocators(test_malloc, test_free, test_realloc) != 0) {
        fprintf(stderr, "wolfSSL_SetAllocators failed\n");
        return -1;
    }
    return 0;
}

static int register_server(const char *address, int port, const char *key_path)
{
    char err[256];

    err[0] = '\0';
    ssl_InitSniffer();
    if (ssl_SetPrivateKey(address, port, key_path, FILETYPE_PEM, NULL,
                          err) != 0) {
        fprintf(stderr, "ssl_SetPrivateKey(%s:%d) failed: %s\n",
                address, port, err);
        return -1;
    }
    return 0;
}

static void shutdown_sniffer(void)
{
    ssl_FreeSniffer();
}

/* which == 0: ssl_DecodePacket. which != 0: ssl_DecodePacketWithSessionInfo. */
static int feed_packet(const unsigned char *pkt, int len, int which,
                       char *err, size_t err_sz)
{
    unsigned char *data = NULL;
    SSLInfo info;
    int ret;

    if (err_sz > 0)
        err[0] = '\0';
    if (which == 0) {
        ret = ssl_DecodePacket(pkt, len, &data, err);
    }
    else {
        memset(&info, 0, sizeof(info));
        ret = ssl_DecodePacketWithSessionInfo(pkt, len, &data, &info, err);
    }
    if (data != NULL) {
        char ignore[80];
        ignore[0] = '\0';
        (void)ssl_FreeDecodeBuffer(&data, ignore);
    }
    return ret;
}

static void build_ipv4_syn(unsigned char pkt[IPV4_PKT_LEN],
                           uint32_t src_be, uint32_t dst_be,
                           uint16_t sport, uint16_t dport, uint32_t seq)
{
    uint16_t sp = htons(sport);
    uint16_t dp = htons(dport);
    uint32_t sq = htonl(seq);

    memset(pkt, 0, IPV4_PKT_LEN);
    pkt[0] = 0x45;             /* IPv4, 20-byte header */
    pkt[2] = 0x00;
    pkt[3] = IPV4_PKT_LEN;     /* total length */
    pkt[8] = 64;               /* TTL */
    pkt[9] = 6;                /* TCP */
    memcpy(pkt + 12, &src_be, 4);
    memcpy(pkt + 16, &dst_be, 4);
    memcpy(pkt + 20, &sp, 2);
    memcpy(pkt + 22, &dp, 2);
    memcpy(pkt + 24, &sq, 4);
    pkt[32] = 0x50;            /* TCP data offset: 5 words */
    pkt[33] = 0x02;            /* SYN, no ACK */
    pkt[34] = 0xff;
    pkt[35] = 0xff;
}

static void build_ipv6_syn(unsigned char pkt[IPV6_PKT_LEN],
                           const unsigned char src[16],
                           const unsigned char dst[16],
                           uint16_t sport, uint16_t dport, uint32_t seq)
{
    uint16_t sp = htons(sport);
    uint16_t dp = htons(dport);
    uint32_t sq = htonl(seq);
    uint16_t plen = htons(20); /* TCP header, no payload */

    memset(pkt, 0, IPV6_PKT_LEN);
    pkt[0] = 0x60;             /* IPv6 */
    memcpy(pkt + 4, &plen, 2);
    pkt[6] = 6;                /* next header: TCP */
    pkt[7] = 64;               /* hop limit */
    memcpy(pkt + 8, src, 16);
    memcpy(pkt + 24, dst, 16);
    memcpy(pkt + 40, &sp, 2);
    memcpy(pkt + 42, &dp, 2);
    memcpy(pkt + 44, &sq, 4);
    pkt[52] = 0x50;
    pkt[53] = 0x02;
    pkt[54] = 0xff;
    pkt[55] = 0xff;
}

/* Sessions retained since after_first, counting the first session as one
 * and every later session by the measured per-session byte cost. */
static unsigned long long retained_sessions(unsigned long long after_first,
                                            unsigned long long unit)
{
    unsigned long long extra;

    if (unit == 0 || g_outstanding < after_first)
        return 0;
    extra = (g_outstanding - after_first) / unit;
    return 1ULL + extra;
}

static int measure_unit(uint32_t src_be, uint32_t dst_be, uint16_t dport,
                        unsigned long long *after_first,
                        unsigned long long *unit)
{
    unsigned char pkt[IPV4_PKT_LEN];
    char err[256];
    unsigned long long mid;
    int ret;

    build_ipv4_syn(pkt, src_be, dst_be, 30000, dport, 1);
    ret = feed_packet(pkt, IPV4_PKT_LEN, 0, err, sizeof(err));
    if (ret != 0) {
        fprintf(stderr, "first SYN decode returned %d (%s)\n", ret, err);
        return -1;
    }
    *after_first = g_outstanding;

    build_ipv4_syn(pkt, src_be, dst_be, 30001, dport, 1);
    mid = g_outstanding;
    ret = feed_packet(pkt, IPV4_PKT_LEN, 1, err, sizeof(err));
    if (ret != 0) {
        fprintf(stderr, "second SYN decode returned %d (%s)\n", ret, err);
        return -1;
    }
    if (g_outstanding < mid) {
        fprintf(stderr, "outstanding shrank on a new SYN\n");
        return -1;
    }
    *unit = g_outstanding - mid;
    printf("per-session allocation: %llu bytes\n",
           (unsigned long long)*unit);
    return 0;
}

static void test_ipv4(const char *key_path)
{
    unsigned char pkt[IPV4_PKT_LEN];
    char err[256];
    uint32_t server;
    uint32_t client;
    uint32_t other;
    unsigned long long base;
    unsigned long long after_first;
    unsigned long long unit;
    unsigned long long before_dups;
    unsigned long long added;
    unsigned long long retained;
    int ret;
    int i;
    const uint16_t dport = 443;

    printf("\n== IPv4 SYN sessions ==\n");
    if (register_server("192.0.2.10", (int)dport, key_path) != 0) {
        g_failures++;
        return;
    }

    server = inet_addr("192.0.2.10");
    client = inet_addr("198.51.100.10");
    other = inet_addr("198.51.100.99");
    base = g_outstanding;

    /* A SYN that does not match the watched address or port must not
     * create a session. This guards the later checks against a parser
     * that never allocates. */
    build_ipv4_syn(pkt, client, inet_addr("192.0.2.99"), 40000, dport, 1);
    ret = feed_packet(pkt, IPV4_PKT_LEN, 0, err, sizeof(err));
    expect_true(ret == WOLFSSL_SNIFFER_ERROR,
                "unregistered IPv4 destination is rejected");
    expect_true(g_outstanding <= base + 256,
                "unregistered IPv4 destination allocates no session");

    build_ipv4_syn(pkt, client, server, 40000, 9, 1);
    ret = feed_packet(pkt, IPV4_PKT_LEN, 0, err, sizeof(err));
    expect_true(ret == WOLFSSL_SNIFFER_ERROR,
                "unregistered IPv4 port is rejected");
    expect_true(g_outstanding <= base + 256,
                "unregistered IPv4 port allocates no session");

    if (measure_unit(client, server, dport, &after_first, &unit) != 0) {
        fprintf(stderr, "FAIL: could not measure IPv4 session size\n");
        g_failures++;
        shutdown_sniffer();
        return;
    }
    expect_true(unit >= MIN_SESSION_BYTES,
                "a new IPv4 SYN retains a session and two TLS objects");

    /* Same 4-tuple, new sequence numbers: retransmitted SYNs. */
    before_dups = g_outstanding;
    for (i = 0; i < DUP_FLOOD; i++) {
        build_ipv4_syn(pkt, client, server, 20000, dport,
                       (uint32_t)(1000 + i));
        ret = feed_packet(pkt, IPV4_PKT_LEN, i & 1, err, sizeof(err));
        if (ret != 0 && ret != WOLFSSL_SNIFFER_ERROR) {
            fprintf(stderr, "duplicate SYN %d returned %d (%s)\n",
                    i, ret, err);
            g_failures++;
            break;
        }
    }
    ssl_RemoveStaleSessions();
    if (unit > 0 && g_outstanding >= before_dups)
        added = (g_outstanding - before_dups) / unit;
    else
        added = 0;
    printf("duplicate SYNs retained extra sessions: %llu "
           "(outstanding %llu -> %llu)\n",
           added, before_dups, g_outstanding);
    expect_true(added <= 1,
                "retransmitted IPv4 SYN reuses the existing session");

    /* Distinct source ports, still aimed at the watched server. */
    for (i = 0; i < UNIQUE_FLOOD; i++) {
        uint16_t sport = (uint16_t)(30002 + (i % 20000));
        uint32_t src = other;
        /* Keep the 4-tuple unique once the port space wraps. */
        src = htonl(ntohl(other) + (uint32_t)(i / 20000));
        build_ipv4_syn(pkt, src, server, sport, dport, 1);
        ret = feed_packet(pkt, IPV4_PKT_LEN, 0, err, sizeof(err));
        if (ret != 0 && ret != WOLFSSL_SNIFFER_ERROR) {
            fprintf(stderr, "unique SYN %d returned %d (%s)\n", i, ret, err);
            g_failures++;
            break;
        }
    }
    ssl_RemoveStaleSessions();
    retained = retained_sessions(after_first, unit);
    printf("IPv4 sessions retained after %d distinct SYNs plus probes: %llu "
           "(outstanding %llu)\n",
           UNIQUE_FLOOD, retained, g_outstanding);
    expect_true(retained <= (unsigned long long)SNIFFER_MAX_RETAINED_SESSIONS
                    + 8ULL,
                "IPv4 SYN sessions are capped");

    shutdown_sniffer();
}

static int measure_unit_v6(const unsigned char src[16],
                           const unsigned char dst[16], uint16_t dport,
                           unsigned long long *after_first,
                           unsigned long long *unit)
{
    unsigned char pkt[IPV6_PKT_LEN];
    char err[256];
    unsigned long long mid;
    int ret;

    build_ipv6_syn(pkt, src, dst, 30000, dport, 1);
    ret = feed_packet(pkt, IPV6_PKT_LEN, 0, err, sizeof(err));
    if (ret != 0) {
        fprintf(stderr, "first IPv6 SYN decode returned %d (%s)\n", ret, err);
        return -1;
    }
    *after_first = g_outstanding;

    build_ipv6_syn(pkt, src, dst, 30001, dport, 1);
    mid = g_outstanding;
    ret = feed_packet(pkt, IPV6_PKT_LEN, 1, err, sizeof(err));
    if (ret != 0) {
        fprintf(stderr, "second IPv6 SYN decode returned %d (%s)\n", ret, err);
        return -1;
    }
    if (g_outstanding < mid)
        return -1;
    *unit = g_outstanding - mid;
    printf("per-session allocation (IPv6): %llu bytes\n",
           (unsigned long long)*unit);
    return 0;
}

static void test_ipv6(const char *key_path)
{
    unsigned char pkt[IPV6_PKT_LEN];
    unsigned char server[16];
    unsigned char client[16];
    unsigned char src[16];
    char err[256];
    unsigned long long after_first;
    unsigned long long unit;
    unsigned long long before_dups;
    unsigned long long added;
    unsigned long long retained;
    int ret;
    int i;
    const uint16_t dport = 443;
    const char *server_txt = "2001:db8::10";
    const char *client_txt = "2001:db8:1::10";

    printf("\n== IPv6 SYN sessions ==\n");
    if (inet_pton(AF_INET6, server_txt, server) != 1 ||
        inet_pton(AF_INET6, client_txt, client) != 1) {
        fprintf(stderr, "inet_pton failed\n");
        g_failures++;
        return;
    }
    /* CheckHeaders() still runs IsServerRegistered() on the 4 bytes at the
     * IPv4 source-address offset after it has accepted an IPv6 header.
     * Those bytes sit inside the IPv6 source address. A captured packet
     * can set them equal to the watched address's first four bytes, which
     * is what lets this SYN reach session creation. */
    memcpy(client + 4, server, 4);
    if (register_server(server_txt, (int)dport, key_path) != 0) {
        g_failures++;
        return;
    }

    if (measure_unit_v6(client, server, dport, &after_first, &unit) != 0) {
        fprintf(stderr, "FAIL: could not measure IPv6 session size\n");
        g_failures++;
        shutdown_sniffer();
        return;
    }
    expect_true(unit >= MIN_SESSION_BYTES,
                "a new IPv6 SYN retains a session and two TLS objects");

    before_dups = g_outstanding;
    for (i = 0; i < DUP_FLOOD; i++) {
        build_ipv6_syn(pkt, client, server, 20000, dport,
                       (uint32_t)(1000 + i));
        ret = feed_packet(pkt, IPV6_PKT_LEN, i & 1, err, sizeof(err));
        if (ret != 0 && ret != WOLFSSL_SNIFFER_ERROR) {
            fprintf(stderr, "IPv6 duplicate SYN %d returned %d (%s)\n",
                    i, ret, err);
            g_failures++;
            break;
        }
    }
    ssl_RemoveStaleSessions();
    if (unit > 0 && g_outstanding >= before_dups)
        added = (g_outstanding - before_dups) / unit;
    else
        added = 0;
    printf("IPv6 duplicate SYNs retained extra sessions: %llu\n", added);
    expect_true(added <= 1,
                "retransmitted IPv6 SYN reuses the existing session");

    for (i = 0; i < UNIQUE_FLOOD; i++) {
        memcpy(src, client, 16);
        /* Vary the low 32 bits so each source address differs. */
        src[12] = (unsigned char)((i >> 24) & 0xff);
        src[13] = (unsigned char)((i >> 16) & 0xff);
        src[14] = (unsigned char)((i >> 8) & 0xff);
        src[15] = (unsigned char)(i & 0xff);
        /* Avoid colliding with the probe client address. */
        if (src[15] == 0 && src[14] == 0 && src[13] == 0 && src[12] == 0)
            src[15] = 1;
        build_ipv6_syn(pkt, src, server, (uint16_t)(40000 + (i % 20000)),
                       dport, 1);
        ret = feed_packet(pkt, IPV6_PKT_LEN, 0, err, sizeof(err));
        if (ret != 0 && ret != WOLFSSL_SNIFFER_ERROR) {
            fprintf(stderr, "IPv6 unique SYN %d returned %d (%s)\n",
                    i, ret, err);
            g_failures++;
            break;
        }
    }
    ssl_RemoveStaleSessions();
    retained = retained_sessions(after_first, unit);
    printf("IPv6 sessions retained after %d distinct SYNs plus probes: %llu\n",
           UNIQUE_FLOOD, retained);
    expect_true(retained <= (unsigned long long)SNIFFER_MAX_RETAINED_SESSIONS
                    + 8ULL,
                "IPv6 SYN sessions are capped");

    shutdown_sniffer();
}

static const char *find_key(int argc, char **argv)
{
    static const char *candidates[] = {
        "certs/server-key.pem",
        "/agent/repos/wolfssl/certs/server-key.pem",
        NULL
    };
    int i;
    FILE *f;

    if (argc > 1)
        return argv[1];
    for (i = 0; candidates[i] != NULL; i++) {
        f = fopen(candidates[i], "rb");
        if (f != NULL) {
            fclose(f);
            return candidates[i];
        }
    }
    return candidates[0];
}

int main(int argc, char **argv)
{
    const char *key_path = find_key(argc, argv);

    printf("sniffer SYN session limit test\n");
    printf("key: %s\n", key_path);
    printf("cap under test: %d retained sessions\n",
           SNIFFER_MAX_RETAINED_SESSIONS);

    if (install_allocators() != 0)
        return 2;

    test_ipv4(key_path);
    test_ipv6(key_path);

    if (g_failures != 0) {
        fprintf(stderr, "\n%d check(s) failed\n", g_failures);
        return 1;
    }
    printf("\nall checks passed\n");
    return 0;
}

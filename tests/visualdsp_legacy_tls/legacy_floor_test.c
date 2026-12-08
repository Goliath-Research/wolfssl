/* Legacy protocol floor for the VisualDSP / Blackfin settings.
 *
 * Built against IDE/VisualDSP/user_settings.h. A peer must not be able to
 * negotiate TLS 1.0, TLS 1.1, or SSL 3.0 with the default client or server
 * methods, and must not be able to select static-RSA or triple-DES suites.
 * This program exits non-zero while any of those negotiations still succeed.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <wolfssl/ssl.h>
#include <wolfssl/error-ssl.h>

#define IO_CAP 65536

typedef WOLFSSL_METHOD *(*method_fn)(void);

typedef struct {
    unsigned char data[IO_CAP];
    int len;
    int rd;
} buf_t;

typedef struct {
    buf_t *in;
    buf_t *out;
} io_t;

static int g_failures = 0;

static int send_cb(WOLFSSL *ssl, char *data, int sz, void *ctx)
{
    io_t *io = (io_t *)ctx;

    (void)ssl;
    if (sz < 0)
        return WOLFSSL_CBIO_ERR_GENERAL;
    if (io->out->len + sz > IO_CAP)
        return WOLFSSL_CBIO_ERR_WANT_WRITE;
    memcpy(io->out->data + io->out->len, data, (size_t)sz);
    io->out->len += sz;
    return sz;
}

static int recv_cb(WOLFSSL *ssl, char *data, int sz, void *ctx)
{
    io_t *io = (io_t *)ctx;
    int avail;

    (void)ssl;
    avail = io->in->len - io->in->rd;
    if (avail <= 0)
        return WOLFSSL_CBIO_ERR_WANT_READ;
    if (sz > avail)
        sz = avail;
    memcpy(data, io->in->data + io->in->rd, (size_t)sz);
    io->in->rd += sz;
    return sz;
}

static void clear_buf(buf_t *b)
{
    b->len = 0;
    b->rd = 0;
}

static int load_server_cred(WOLFSSL_CTX *ctx)
{
    if (wolfSSL_CTX_use_certificate_file(ctx, "certs/server-cert.pem",
            WOLFSSL_FILETYPE_PEM) != WOLFSSL_SUCCESS)
        return -1;
    if (wolfSSL_CTX_use_PrivateKey_file(ctx, "certs/server-key.pem",
            WOLFSSL_FILETYPE_PEM) != WOLFSSL_SUCCESS)
        return -1;
    return 0;
}

static int load_client_ca(WOLFSSL_CTX *ctx)
{
    if (wolfSSL_CTX_load_verify_locations(ctx, "certs/ca-cert.pem", NULL)
            != WOLFSSL_SUCCESS)
        return -1;
    return 0;
}

static void bind_io(WOLFSSL *ssl, io_t *io)
{
    wolfSSL_SSLSetIORecv(ssl, recv_cb);
    wolfSSL_SSLSetIOSend(ssl, send_cb);
    wolfSSL_SetIOReadCtx(ssl, io);
    wolfSSL_SetIOWriteCtx(ssl, io);
}

/* Returns 1 when the handshake completes, 0 when it is refused. */
static int drive_handshake(WOLFSSL *client, WOLFSSL *server,
                           const char **version, const char **cipher)
{
    int i;

    for (i = 0; i < 40; i++) {
        int rc, rs;

        rc = wolfSSL_connect(client);
        rs = wolfSSL_accept(server);
        if (rc == WOLFSSL_SUCCESS && rs == WOLFSSL_SUCCESS) {
            if (version != NULL)
                *version = wolfSSL_get_version(server);
            if (cipher != NULL)
                *cipher = wolfSSL_get_cipher_name(server);
            return 1;
        }
        if (rc != WOLFSSL_SUCCESS) {
            int err = wolfSSL_get_error(client, rc);
            if (err != WOLFSSL_ERROR_WANT_READ &&
                    err != WOLFSSL_ERROR_WANT_WRITE)
                return 0;
        }
        if (rs != WOLFSSL_SUCCESS) {
            int err = wolfSSL_get_error(server, rs);
            if (err != WOLFSSL_ERROR_WANT_READ &&
                    err != WOLFSSL_ERROR_WANT_WRITE)
                return 0;
        }
    }
    return 0;
}

static int handshake_methods(method_fn client_m, method_fn server_m,
                             const char *cipher_list, const char **version,
                             const char **cipher)
{
    WOLFSSL_CTX *cctx = NULL;
    WOLFSSL_CTX *sctx = NULL;
    WOLFSSL *client = NULL;
    WOLFSSL *server = NULL;
    WOLFSSL_METHOD *cm = NULL;
    WOLFSSL_METHOD *sm = NULL;
    buf_t c2s;
    buf_t s2c;
    io_t cio;
    io_t sio;
    int ok = 0;

    clear_buf(&c2s);
    clear_buf(&s2c);
    cm = client_m();
    sm = server_m();
    if (cm == NULL || sm == NULL)
        goto done;
    cctx = wolfSSL_CTX_new(cm);
    sctx = wolfSSL_CTX_new(sm);
    if (cctx == NULL || sctx == NULL)
        goto done;
    if (load_client_ca(cctx) != 0 || load_server_cred(sctx) != 0) {
        fprintf(stderr, "HARNESS: credential load failed\n");
        goto done;
    }
#ifdef SINGLE_THREADED
    if (wolfSSL_CTX_new_rng(cctx) != WOLFSSL_SUCCESS ||
            wolfSSL_CTX_new_rng(sctx) != WOLFSSL_SUCCESS)
        goto done;
#endif
    if (cipher_list != NULL) {
        if (wolfSSL_CTX_set_cipher_list(cctx, cipher_list) != WOLFSSL_SUCCESS ||
                wolfSSL_CTX_set_cipher_list(sctx, cipher_list) != WOLFSSL_SUCCESS)
            goto done;
    }
    client = wolfSSL_new(cctx);
    server = wolfSSL_new(sctx);
    if (client == NULL || server == NULL)
        goto done;
    cio.in = &s2c;
    cio.out = &c2s;
    sio.in = &c2s;
    sio.out = &s2c;
    bind_io(client, &cio);
    bind_io(server, &sio);
    ok = drive_handshake(client, server, version, cipher);

done:
    wolfSSL_free(client);
    wolfSSL_free(server);
    wolfSSL_CTX_free(cctx);
    wolfSSL_CTX_free(sctx);
    return ok;
}

static void expect_refused(const char *name, method_fn client_m,
                           method_fn server_m, const char *cipher_list)
{
    const char *version = NULL;
    const char *cipher = NULL;
    int ok = handshake_methods(client_m, server_m, cipher_list, &version,
                               &cipher);

    if (ok) {
        fprintf(stderr, "FAIL %s: negotiated %s %s\n", name,
                version != NULL ? version : "?",
                cipher != NULL ? cipher : "?");
        g_failures++;
    }
    else {
        printf("ok   %s: refused\n", name);
    }
}

static int suite_is_compiled(const char *list)
{
    WOLFSSL_CTX *ctx;
    int compiled;

#if defined(WOLFSSL_TLS13)
    ctx = wolfSSL_CTX_new(wolfTLSv1_2_server_method());
#else
    ctx = wolfSSL_CTX_new(wolfSSLv23_server_method());
#endif
    if (ctx == NULL)
        return 0;
    compiled = wolfSSL_CTX_set_cipher_list(ctx, list) == WOLFSSL_SUCCESS;
    wolfSSL_CTX_free(ctx);
    return compiled;
}

static void expect_suite_refused(const char *list)
{
    char name[80];

    snprintf(name, sizeof(name), "suite %s", list);
    if (!suite_is_compiled(list)) {
        printf("ok   %s: not compiled\n", name);
        return;
    }
    expect_refused(name, wolfTLSv1_2_client_method, wolfTLSv1_2_server_method,
                   list);
}

static void expect_min_version(const char *name, method_fn fn)
{
    WOLFSSL_CTX *ctx;
    int minv;

    ctx = wolfSSL_CTX_new(fn());
    if (ctx == NULL) {
        fprintf(stderr, "FAIL %s: context was not created\n", name);
        g_failures++;
        return;
    }
    minv = wolfSSL_CTX_get_min_proto_version(ctx);
    wolfSSL_CTX_free(ctx);
    if (minv < TLS1_2_VERSION) {
        fprintf(stderr, "FAIL %s: minimum protocol is 0x%04x\n", name, minv);
        g_failures++;
    }
    else {
        printf("ok   %s: minimum protocol 0x%04x\n", name, minv);
    }
}

/* ClientHello bytes the default client actually writes. */
static int capture_client_hello(method_fn fn, unsigned char *out, int cap,
                                int *out_len)
{
    WOLFSSL_CTX *ctx;
    WOLFSSL *ssl;
    buf_t to_server;
    buf_t to_client;
    io_t io;
    int rc;

    *out_len = 0;
    clear_buf(&to_server);
    clear_buf(&to_client);
    ctx = wolfSSL_CTX_new(fn());
    if (ctx == NULL)
        return -1;
    if (load_client_ca(ctx) != 0) {
        wolfSSL_CTX_free(ctx);
        return -1;
    }
#ifdef SINGLE_THREADED
    if (wolfSSL_CTX_new_rng(ctx) != WOLFSSL_SUCCESS) {
        wolfSSL_CTX_free(ctx);
        return -1;
    }
#endif
    ssl = wolfSSL_new(ctx);
    if (ssl == NULL) {
        wolfSSL_CTX_free(ctx);
        return -1;
    }
    io.in = &to_client;
    io.out = &to_server;
    bind_io(ssl, &io);
    rc = wolfSSL_connect(ssl);
    if (rc == WOLFSSL_SUCCESS || to_server.len <= 0) {
        wolfSSL_free(ssl);
        wolfSSL_CTX_free(ctx);
        return -1;
    }
    if (to_server.len > cap)
        to_server.len = cap;
    memcpy(out, to_server.data, (size_t)to_server.len);
    *out_len = to_server.len;
    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
    return 0;
}

/* Return 1 if the ClientHello offers SSL 3.0, TLS 1.0, or TLS 1.1. */
static int client_hello_offers_old(const unsigned char *buf, int len)
{
    int off = 0;

    while (off + 5 <= len) {
        int rec_len, body, hs, hs_len, pos, sid_len, cs_len, comp_len, ext_len;
        int end;

        if (buf[off] != 22)
            return 0;
        rec_len = (buf[off + 3] << 8) | buf[off + 4];
        if (off + 5 + rec_len > len)
            return 0;
        body = off + 5;
        if (rec_len < 4)
            return 0;
        hs = buf[body];
        hs_len = (buf[body + 1] << 16) | (buf[body + 2] << 8) | buf[body + 3];
        if (hs != 1)
            return 0;
        pos = body + 4;
        end = pos + hs_len;
        if (end > off + 5 + rec_len)
            return 0;
        if (pos + 2 + 32 + 1 > end)
            return 0;
        /* Legacy client version. */
        if (buf[pos] == 0x03 && buf[pos + 1] < 0x03)
            return 1;
        pos += 2 + 32;
        sid_len = buf[pos];
        pos += 1 + sid_len;
        if (pos + 2 > end)
            return 0;
        cs_len = (buf[pos] << 8) | buf[pos + 1];
        pos += 2 + cs_len;
        if (pos + 1 > end)
            return 0;
        comp_len = buf[pos];
        pos += 1 + comp_len;
        if (pos == end)
            return 0;
        if (pos + 2 > end)
            return 0;
        ext_len = (buf[pos] << 8) | buf[pos + 1];
        pos += 2;
        if (pos + ext_len > end)
            return 0;
        end = pos + ext_len;
        while (pos + 4 <= end) {
            int etype = (buf[pos] << 8) | buf[pos + 1];
            int elen = (buf[pos + 2] << 8) | buf[pos + 3];
            int epos;

            pos += 4;
            if (pos + elen > end)
                return 0;
            if (etype == 0x002b && elen >= 1) {
                int list_len = buf[pos];
                epos = pos + 1;
                if (1 + list_len > elen)
                    return 0;
                while (epos + 1 < pos + 1 + list_len) {
                    if (buf[epos] == 0x03 && buf[epos + 1] < 0x03)
                        return 1;
                    epos += 2;
                }
            }
            pos += elen;
        }
        return 0;
    }
    return 0;
}

static void expect_client_omits_old(const char *name, method_fn fn)
{
    unsigned char hello[IO_CAP];
    int hello_len = 0;

    if (capture_client_hello(fn, hello, IO_CAP, &hello_len) != 0) {
        fprintf(stderr, "FAIL %s: client wrote no ClientHello\n", name);
        g_failures++;
        return;
    }
    if (client_hello_offers_old(hello, hello_len)) {
        fprintf(stderr, "FAIL %s: ClientHello offers a protocol below TLS 1.2\n",
                name);
        g_failures++;
    }
    else {
        printf("ok   %s: ClientHello stays at TLS 1.2 or newer\n", name);
    }
}

static void put16(unsigned char *p, int v)
{
    p[0] = (unsigned char)((v >> 8) & 0xff);
    p[1] = (unsigned char)(v & 0xff);
}

/* Feed a TLS ClientHello of the given legacy minor version to the server
 * method and return 1 if the server answers with a ServerHello. */
static int server_accepts_legacy_hello(method_fn server_m, unsigned char minor)
{
    static const unsigned char suites[] = {
        0xc0, 0x2f, /* ECDHE-RSA-AES128-GCM-SHA256 */
        0xc0, 0x27, /* ECDHE-RSA-AES128-CBC-SHA256 */
        0xc0, 0x13, /* ECDHE-RSA-AES128-CBC-SHA */
        0x00, 0x3c, /* RSA-AES128-CBC-SHA256 */
        0x00, 0x2f, /* RSA-AES128-CBC-SHA */
        0x00, 0x0a  /* RSA-3DES-CBC-SHA */
    };
    unsigned char ch[256];
    int hs_body, hs_len, rec_len, n;
    WOLFSSL_CTX *ctx;
    WOLFSSL *ssl;
    buf_t to_server;
    buf_t to_client;
    io_t io;
    int rc, err;

    hs_body = 2 + 32 + 1 + 2 + (int)sizeof(suites) + 1 + 1;
    hs_len = 4 + hs_body;
    rec_len = hs_len;
    n = 0;
    ch[n++] = 22;
    ch[n++] = 3;
    ch[n++] = minor;
    put16(ch + n, rec_len);
    n += 2;
    ch[n++] = 1;
    ch[n++] = (unsigned char)((hs_body >> 16) & 0xff);
    ch[n++] = (unsigned char)((hs_body >> 8) & 0xff);
    ch[n++] = (unsigned char)(hs_body & 0xff);
    ch[n++] = 3;
    ch[n++] = minor;
    memset(ch + n, 0x11, 32);
    n += 32;
    ch[n++] = 0;
    put16(ch + n, (int)sizeof(suites));
    n += 2;
    memcpy(ch + n, suites, sizeof(suites));
    n += (int)sizeof(suites);
    ch[n++] = 1;
    ch[n++] = 0;

    clear_buf(&to_server);
    clear_buf(&to_client);
    memcpy(to_server.data, ch, (size_t)n);
    to_server.len = n;

    ctx = wolfSSL_CTX_new(server_m());
    if (ctx == NULL)
        return 0;
    if (load_server_cred(ctx) != 0) {
        wolfSSL_CTX_free(ctx);
        return 0;
    }
#ifdef SINGLE_THREADED
    if (wolfSSL_CTX_new_rng(ctx) != WOLFSSL_SUCCESS) {
        wolfSSL_CTX_free(ctx);
        return 0;
    }
#endif
    ssl = wolfSSL_new(ctx);
    if (ssl == NULL) {
        wolfSSL_CTX_free(ctx);
        return 0;
    }
    io.in = &to_server;
    io.out = &to_client;
    bind_io(ssl, &io);
    rc = wolfSSL_accept(ssl);
    err = wolfSSL_get_error(ssl, rc);
    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);

    /* ServerHello is handshake type 2. Its version sits after the 5-byte
     * record header and the 4-byte handshake header. */
    if (to_client.len >= 11 && to_client.data[0] == 22 &&
            to_client.data[5] == 2 && to_client.data[9] == 3 &&
            to_client.data[10] < 3)
        return 1;
    if (rc == WOLFSSL_SUCCESS)
        return 1;
    if (err == VERSION_ERROR)
        return 0;
    /* A fatal alert other than protocol_version means the version was
     * parsed and the handshake continued. protocol_version is 70. */
    if (to_client.len >= 7 && to_client.data[0] == 21) {
        if (to_client.data[6] == 70)
            return 0;
        return 1;
    }
    return 0;
}

static void expect_server_rejects_legacy(const char *name, method_fn fn,
                                        unsigned char minor)
{
    if (server_accepts_legacy_hello(fn, minor)) {
        fprintf(stderr, "FAIL %s: server accepted legacy minor 0x%02x\n",
                name, minor);
        g_failures++;
    }
    else {
        printf("ok   %s: server rejected legacy minor 0x%02x\n", name, minor);
    }
}

int main(void)
{
    if (wolfSSL_Init() != WOLFSSL_SUCCESS) {
        fprintf(stderr, "HARNESS: wolfSSL_Init failed\n");
        return 2;
    }

    expect_min_version("default server floor", wolfTLS_server_method);
    expect_min_version("v23 server floor", wolfSSLv23_server_method);
    expect_min_version("default client floor", wolfTLS_client_method);
    expect_min_version("v23 client floor", wolfSSLv23_client_method);

    expect_client_omits_old("default client hello", wolfTLS_client_method);
    expect_client_omits_old("v23 client hello", wolfSSLv23_client_method);

    expect_server_rejects_legacy("default server tls10",
                                 wolfTLS_server_method, 0x01);
    expect_server_rejects_legacy("default server tls11",
                                 wolfTLS_server_method, 0x02);
    expect_server_rejects_legacy("default server ssl3",
                                 wolfTLS_server_method, 0x00);
    expect_server_rejects_legacy("v23 server tls10",
                                 wolfSSLv23_server_method, 0x01);
    expect_server_rejects_legacy("v23 server tls11",
                                 wolfSSLv23_server_method, 0x02);
    expect_server_rejects_legacy("v23 server ssl3",
                                 wolfSSLv23_server_method, 0x00);

#if defined(WOLFSSL_ALLOW_SSLV3) && !defined(NO_OLD_TLS)
    expect_refused("ssl3 method pair",
                   wolfSSLv3_client_method, wolfSSLv3_server_method, NULL);
    expect_server_rejects_legacy("ssl3 server method",
                                 wolfSSLv3_server_method, 0x00);
#endif

    expect_suite_refused("AES128-SHA");
    expect_suite_refused("AES128-SHA256");
    expect_suite_refused("AES128-GCM-SHA256");
    expect_suite_refused("DES-CBC3-SHA");

    wolfSSL_Cleanup();
    if (g_failures != 0) {
        fprintf(stderr, "%d legacy negotiation(s) still succeed\n", g_failures);
        return 1;
    }
    printf("legacy protocol floor holds\n");
    return 0;
}

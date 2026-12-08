/* Host test for the RZ/N2L sample TLS server reply copy.
 *
 * wolfSSL_TLS_server_do() is the function under test. This file supplies a
 * client and a POSIX stand-in for the FreeRTOS sockets that function calls.
 * The reply copy, the wolfSSL read, and the wolfSSL write are the sample's.
 *
 * Expected behavior (the behavior after the fix): whatever application data
 * the client sends, the server writes back only the fixed reply
 * "I hear ya fa shizzle!\n", and nothing past that constant.
 * While the sample sizes that copy from the client read count, a payload
 * longer than the reply makes this test fail.
 */
#include "wolfssl_demo.h"

#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>

extern WOLFSSL_CTX *server_ctx;
extern volatile int rzn2l_listen_ready;
void rzn2l_test_shutdown_listener(void);

/* wolf_server.c passes *reply (a char) to XSTRLEN, which is strlen. The value
 * is overwritten by wolfSSL_read before it is used. On this host that call
 * would fault; treat a non-pointer the same way a board with that address
 * mapped would, and leave every real string length alone. */
size_t __real_strlen(const char *s);
size_t __wrap_strlen(const char *s)
{
    uintptr_t addr = (uintptr_t)s;
    if (addr < 4096u)
        return 0;
    return __real_strlen(s);
}

static const char kReply[] = "I hear ya fa shizzle!\n";

static void *server_thread(void *arg)
{
    TestInfo *info = (TestInfo *)arg;
    (void)wolfSSL_TLS_server_do(info);
    return NULL;
}

static int load_file(const char *path, unsigned char *buf, long cap, long *out)
{
    FILE *f = fopen(path, "rb");
    long n;
    if (f == NULL)
        return -1;
    n = (long)fread(buf, 1, (size_t)cap, f);
    fclose(f);
    if (n <= 0 || n >= cap)
        return -1;
    *out = n;
    return 0;
}

/* One handshake and one application message. Returns 0 when the bytes written
 * back are exactly kReply. */
static int exchange(const char *repo, const char *name,
                    const unsigned char *payload, int payload_len)
{
    int fd = -1;
    int ret = -1;
    int err;
    WOLFSSL_CTX *ctx = NULL;
    WOLFSSL *ssl = NULL;
    struct sockaddr_in addr;
    unsigned char ca[8192];
    unsigned char got[512];
    long ca_len = 0;
    int got_len = 0;
    char cert_path[512];
    char key_path[512];
    char ca_path[512];
    size_t reply_len = __real_strlen(kReply);
    int nonzero_tail = 0;
    int i;

    snprintf(cert_path, sizeof(cert_path), "%s/certs/client-cert.der", repo);
    snprintf(key_path, sizeof(key_path), "%s/certs/client-key.der", repo);
    snprintf(ca_path, sizeof(ca_path), "%s/certs/ca-cert.der", repo);

    ctx = wolfSSL_CTX_new(wolfSSLv23_client_method());
    if (ctx == NULL) {
        fprintf(stderr, "%s: wolfSSL_CTX_new failed\n", name);
        goto done;
    }
    if (load_file(ca_path, ca, (long)sizeof(ca), &ca_len) != 0) {
        fprintf(stderr, "%s: cannot read CA file %s\n", name, ca_path);
        goto done;
    }
    if (wolfSSL_CTX_load_verify_buffer(ctx, ca, (long)ca_len,
                                       SSL_FILETYPE_ASN1) != SSL_SUCCESS) {
        fprintf(stderr, "%s: load_verify_buffer failed\n", name);
        goto done;
    }
    if (wolfSSL_CTX_use_certificate_file(ctx, cert_path, SSL_FILETYPE_ASN1)
            != SSL_SUCCESS) {
        fprintf(stderr, "%s: use_certificate_file failed\n", name);
        goto done;
    }
    if (wolfSSL_CTX_use_PrivateKey_file(ctx, key_path, SSL_FILETYPE_ASN1)
            != SSL_SUCCESS) {
        fprintf(stderr, "%s: use_PrivateKey_file failed\n", name);
        goto done;
    }

    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        fprintf(stderr, "%s: socket failed\n", name);
        goto done;
    }
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(DEFAULT_PORT);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        fprintf(stderr, "%s: connect failed\n", name);
        goto done;
    }

    ssl = wolfSSL_new(ctx);
    if (ssl == NULL) {
        fprintf(stderr, "%s: wolfSSL_new failed\n", name);
        goto done;
    }
    if (wolfSSL_set_fd(ssl, fd) != WOLFSSL_SUCCESS) {
        fprintf(stderr, "%s: set_fd failed\n", name);
        goto done;
    }
    err = wolfSSL_connect(ssl);
    if (err != WOLFSSL_SUCCESS) {
        fprintf(stderr, "%s: wolfSSL_connect failed: %d\n", name,
                wolfSSL_get_error(ssl, err));
        goto done;
    }
    if (wolfSSL_write(ssl, payload, payload_len) != payload_len) {
        fprintf(stderr, "%s: wolfSSL_write failed: %d\n", name,
                wolfSSL_get_error(ssl, 0));
        goto done;
    }

    while (got_len < (int)sizeof(got)) {
        int n = wolfSSL_read(ssl, got + got_len, (int)sizeof(got) - got_len);
        if (n > 0) {
            got_len += n;
            continue;
        }
        err = wolfSSL_get_error(ssl, n);
        if (err == WOLFSSL_ERROR_WANT_READ || err == WOLFSSL_ERROR_WANT_WRITE)
            continue;
        break;
    }

    for (i = (int)reply_len; i < got_len; i++) {
        if (got[i] != 0)
            nonzero_tail++;
    }
    fprintf(stderr,
            "%s: sent %d, got %d, reply %zu, prefix_ok %d, nonzero_tail %d\n",
            name, payload_len, got_len, reply_len,
            (got_len >= (int)reply_len &&
             memcmp(got, kReply, reply_len) == 0),
            nonzero_tail);

    if (got_len == (int)reply_len && memcmp(got, kReply, reply_len) == 0)
        ret = 0;
    else
        fprintf(stderr, "%s: reply was not the fixed constant alone\n", name);

done:
    if (ssl != NULL) {
        wolfSSL_shutdown(ssl);
        wolfSSL_free(ssl);
    }
    if (ctx != NULL)
        wolfSSL_CTX_free(ctx);
    if (fd >= 0)
        close(fd);
    return ret;
}

int main(int argc, char **argv)
{
    const char *repo = argc > 1 ? argv[1] : ".";
    TestInfo info;
    pthread_t thread;
    int spins;
    int failed = 0;
    unsigned char long_payload[64];
    unsigned char max_payload[255];
    unsigned char short_payload[] = { 'h', 'i' };
    struct sigaction sa;

    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = SIG_IGN;
    sigaction(SIGPIPE, &sa, NULL);
    alarm(30);

    memset(long_payload, 'A', sizeof(long_payload));
    memset(max_payload, 'B', sizeof(max_payload));

    wolfSSL_TLS_server_init();
    if (server_ctx == NULL) {
        fprintf(stderr, "server init failed\n");
        return 1;
    }

    memset(&info, 0, sizeof(info));
    info.port = DEFAULT_PORT;
    info.ctx = server_ctx;
    if (pthread_create(&thread, NULL, server_thread, &info) != 0) {
        fprintf(stderr, "pthread_create failed\n");
        return 1;
    }

    for (spins = 0; spins < 2000 && !rzn2l_listen_ready; spins++)
        usleep(1000);
    if (!rzn2l_listen_ready) {
        fprintf(stderr, "server did not listen\n");
        rzn2l_test_shutdown_listener();
        pthread_join(thread, NULL);
        return 1;
    }

    /* Shorter than the reply, longer than the reply, and the read maximum. */
    if (exchange(repo, "short", short_payload, (int)sizeof(short_payload)) != 0)
        failed = 1;
    if (exchange(repo, "long", long_payload, (int)sizeof(long_payload)) != 0)
        failed = 1;
    if (exchange(repo, "max", max_payload, (int)sizeof(max_payload)) != 0)
        failed = 1;

    rzn2l_test_shutdown_listener();
    pthread_join(thread, NULL);
    if (server_ctx != NULL) {
        wolfSSL_CTX_free(server_ctx);
        server_ctx = NULL;
    }
    wolfSSL_Cleanup();
    return failed ? 1 : 0;
}

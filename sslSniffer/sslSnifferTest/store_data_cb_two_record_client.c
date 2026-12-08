/* Client used by store_data_cb_overflow_test.sh.
 * Sends two TLS 1.3 application-data records, separated so they leave the
 * host as two TCP segments. The test then places those segments into one
 * packet, which is the input the sniffer store-data callback mishandles.
 */
#include <wolfssl/options.h>
#include <wolfssl/ssl.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

int main(int argc, char** argv)
{
    const char* host;
    int port;
    const char* msg1;
    const char* msg2;
    int msg1Sz;
    int msg2Sz;
    int sock;
    int one = 1;
    struct sockaddr_in addr;
    WOLFSSL_CTX* ctx;
    WOLFSSL* ssl;
    int ret;
    int groups[1];

    if (argc != 5) {
        fprintf(stderr, "usage: %s host port msg1 msg2\n", argv[0]);
        return 2;
    }
    host = argv[1];
    port = atoi(argv[2]);
    msg1 = argv[3];
    msg2 = argv[4];
    msg1Sz = (int)strlen(msg1);
    msg2Sz = (int)strlen(msg2);

    if (wolfSSL_Init() != WOLFSSL_SUCCESS)
        return 1;
    ctx = wolfSSL_CTX_new(wolfTLSv1_3_client_method());
    if (ctx == NULL)
        return 1;
    wolfSSL_CTX_set_verify(ctx, WOLFSSL_VERIFY_NONE, NULL);
    groups[0] = WOLFSSL_ECC_SECP256R1;
    if (wolfSSL_CTX_set_groups(ctx, groups, 1) != WOLFSSL_SUCCESS) {
        fprintf(stderr, "set_groups failed\n");
        return 1;
    }

    sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0)
        return 1;
    setsockopt(sock, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((unsigned short)port);
    if (inet_pton(AF_INET, host, &addr.sin_addr) != 1)
        return 1;
    if (connect(sock, (struct sockaddr*)&addr, sizeof(addr)) != 0) {
        perror("connect");
        return 1;
    }

    ssl = wolfSSL_new(ctx);
    if (ssl == NULL)
        return 1;
    wolfSSL_set_fd(ssl, sock);
    ret = wolfSSL_connect(ssl);
    if (ret != WOLFSSL_SUCCESS) {
        fprintf(stderr, "handshake failed %d\n", wolfSSL_get_error(ssl, ret));
        return 1;
    }

    ret = wolfSSL_write(ssl, msg1, msg1Sz);
    if (ret != msg1Sz) {
        fprintf(stderr, "write1 failed %d\n", wolfSSL_get_error(ssl, ret));
        return 1;
    }
    usleep(50000);
    ret = wolfSSL_write(ssl, msg2, msg2Sz);
    if (ret != msg2Sz) {
        fprintf(stderr, "write2 failed %d\n", wolfSSL_get_error(ssl, ret));
        return 1;
    }
    usleep(50000);
    wolfSSL_shutdown(ssl);
    wolfSSL_free(ssl);
    close(sock);
    wolfSSL_CTX_free(ctx);
    wolfSSL_Cleanup();
    fprintf(stderr, "wrote %d and %d\n", msg1Sz, msg2Sz);
    return 0;
}

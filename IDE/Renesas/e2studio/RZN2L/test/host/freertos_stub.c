/* POSIX mapping for the FreeRTOS+TCP calls wolf_server.c makes.
 * The byte counts, buffers, and wolfSSL calls stay in wolf_server.c. */
#include "FreeRTOS_Sockets.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <string.h>
#include <unistd.h>

volatile int rzn2l_listen_ready = 0;
static Socket_t listening_fd = FREERTOS_INVALID_SOCKET;

uint16_t FreeRTOS_htons(uint16_t port)
{
    return htons(port);
}

Socket_t FreeRTOS_socket(int domain, int type, int protocol)
{
    return (Socket_t)socket(domain, type, protocol);
}

int FreeRTOS_setsockopt(Socket_t sock, int level, int opt,
                        const void *val, size_t len)
{
    (void)level;
    (void)opt;
    (void)val;
    (void)len;
    /* The sample passes a FreeRTOS tick count, not a struct timeval. */
    (void)sock;
    return 0;
}

int FreeRTOS_bind(Socket_t sock, struct freertos_sockaddr *addr, socklen_t len)
{
    struct sockaddr_in in;
    int on = 1;

    (void)len;
    memset(&in, 0, sizeof(in));
    in.sin_family = AF_INET;
    in.sin_port = addr->sin_port;
    /* The sample leaves the address unset (INADDR_ANY). Bind the loopback
     * address so this host test does not listen on every interface. */
    in.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
    return bind(sock, (struct sockaddr *)&in, sizeof(in));
}

int FreeRTOS_listen(Socket_t sock, int backlog)
{
    int ret = listen(sock, backlog);
    if (ret == 0) {
        listening_fd = sock;
        rzn2l_listen_ready = 1;
    }
    return ret;
}

Socket_t FreeRTOS_accept(Socket_t sock, struct freertos_sockaddr *addr,
                         socklen_t *len)
{
    struct sockaddr_in in;
    socklen_t in_len = sizeof(in);
    int fd = accept(sock, (struct sockaddr *)&in, &in_len);

    if (fd >= 0 && addr != NULL) {
        memset(addr, 0, sizeof(*addr));
        addr->sin_family = AF_INET;
        addr->sin_port = in.sin_port;
        addr->sin_addr = ntohl(in.sin_addr.s_addr);
    }
    if (len != NULL)
        *len = sizeof(*addr);
    return (Socket_t)fd;
}

int FreeRTOS_shutdown(Socket_t sock, int how)
{
    if (sock < 0)
        return -1;
    return shutdown(sock, how);
}

int FreeRTOS_closesocket(Socket_t sock)
{
    if (sock < 0)
        return -1;
    if (sock == listening_fd)
        listening_fd = FREERTOS_INVALID_SOCKET;
    return close(sock);
}

void rzn2l_test_shutdown_listener(void)
{
    if (listening_fd >= 0) {
        shutdown(listening_fd, SHUT_RDWR);
        close(listening_fd);
        listening_fd = FREERTOS_INVALID_SOCKET;
    }
}

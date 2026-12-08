/* Host stand-in for FreeRTOS+TCP sockets. The names match the calls in
 * wolf_server.c; freertos_stub.c maps them onto POSIX sockets. */
#ifndef RZN2L_HOST_FREERTOS_SOCKETS_H
#define RZN2L_HOST_FREERTOS_SOCKETS_H

#include <stdint.h>
#include <stddef.h>
#include <sys/socket.h>

#include "FreeRTOS_IP.h"

typedef int Socket_t;

#define FREERTOS_INVALID_SOCKET (-1)
#define FREERTOS_AF_INET        AF_INET
#define FREERTOS_SOCK_STREAM    SOCK_STREAM
#define FREERTOS_IPPROTO_TCP    IPPROTO_TCP
#define FREERTOS_SO_RCVTIMEO    SO_RCVTIMEO
#define FREERTOS_SHUT_RDWR      SHUT_RDWR

struct freertos_sockaddr {
    uint8_t  sin_len;
    uint8_t  sin_family;
    uint16_t sin_port;
    uint32_t sin_addr;
};

uint16_t FreeRTOS_htons(uint16_t port);
Socket_t FreeRTOS_socket(int domain, int type, int protocol);
int FreeRTOS_setsockopt(Socket_t sock, int level, int opt,
                        const void *val, size_t len);
int FreeRTOS_bind(Socket_t sock, struct freertos_sockaddr *addr, socklen_t len);
int FreeRTOS_listen(Socket_t sock, int backlog);
Socket_t FreeRTOS_accept(Socket_t sock, struct freertos_sockaddr *addr,
                         socklen_t *len);
int FreeRTOS_shutdown(Socket_t sock, int how);
int FreeRTOS_closesocket(Socket_t sock);

/* Test hook: set once FreeRTOS_listen has been called. */
extern volatile int rzn2l_listen_ready;
void rzn2l_test_shutdown_listener(void);

#endif

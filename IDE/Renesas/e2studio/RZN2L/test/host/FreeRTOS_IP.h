/* Host stand-in for the FreeRTOS+TCP headers included by wolfssl_demo.h.
 * Layout only: the socket calls are implemented in freertos_stub.c. */
#ifndef RZN2L_HOST_FREERTOS_IP_H
#define RZN2L_HOST_FREERTOS_IP_H

#include <stdint.h>

typedef int BaseType_t;
typedef uint32_t TickType_t;

#ifndef portMAX_DELAY
#define portMAX_DELAY 0xffffffffu
#endif

#ifndef configASSERT
#define configASSERT(x) do { (void)(x); } while (0)
#endif

#endif

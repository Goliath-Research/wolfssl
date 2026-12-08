/* Host stand-in for the Analog Devices compiler builtins header. */
#ifndef BUILTINS_H
#define BUILTINS_H
/* Analog Devices compiler builtins named by WOLFSSL_HAVE_MIN / WOLFSSL_HAVE_MAX. */
#ifndef min
#define min(a, b) ((a) < (b) ? (a) : (b))
#endif
#ifndef max
#define max(a, b) ((a) > (b) ? (a) : (b))
#endif
#endif

/* Test stand-in for the Analog Devices compiler header included by
 * IDE/VisualDSP/user_settings.h under BLACKFIN_BUILD.
 * That settings file defines WOLFSSL_HAVE_MIN and WOLFSSL_HAVE_MAX, so
 * wolfSSL expects the platform to provide min and max.
 */
#ifndef VISUALDSP_TEST_BUILTINS_H
#define VISUALDSP_TEST_BUILTINS_H

#ifndef min
#define min(a, b) ((a) < (b) ? (a) : (b))
#endif
#ifndef max
#define max(a, b) ((a) > (b) ? (a) : (b))
#endif

#endif

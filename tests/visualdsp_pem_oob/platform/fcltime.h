/* Test stand-in for the Fusion time header included by
 * IDE/VisualDSP/user_settings.h. That file then defines time_t as fclTime_t
 * and XTIME as fclTime. The PEM length tests do not depend on the clock.
 */
#ifndef VISUALDSP_TEST_FCLTIME_H
#define VISUALDSP_TEST_FCLTIME_H

typedef long fclTime_t;

struct tm;

fclTime_t fclTime(fclTime_t *tod);
char *fclCtime(const fclTime_t *tod);

/* USER_TIME in the VisualDSP settings selects WOLFSSL_GMTIME, and wc_port.h
 * then calls gmtime_r. Declare it so asn.c can compile. The PEM tests do not
 * call it; the libc definition is used if a date helper is linked.
 */
struct tm *gmtime_r(const fclTime_t *timer, struct tm *result);

#endif

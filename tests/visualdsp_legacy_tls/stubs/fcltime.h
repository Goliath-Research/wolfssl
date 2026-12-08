#ifndef FCLTIME_H
#define FCLTIME_H
/* Included before user_settings.h renames time_t. Pull the host clock in
 * first so later wolfSSL time code sees one struct tm. */
#include <time.h>
#include <sys/time.h>
typedef time_t fclTime_t;
#define HAVE_TM_TYPE
fclTime_t fclTime(fclTime_t *tod);
char *fclCtime(const fclTime_t *tod);
#endif

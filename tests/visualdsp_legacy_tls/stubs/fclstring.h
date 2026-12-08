#ifndef FCLSTRING_H
#define FCLSTRING_H
#include <stdarg.h>
#include <string.h>
#include <strings.h>
/* STRING_USER in the VisualDSP settings replaces wolfSSL's default string
 * macros but does not define these two. Map them to the C library. */
#ifndef XSTRCMP
#define XSTRCMP(s1, s2) strcmp((s1), (s2))
#endif
#ifndef XSTRCASECMP
#define XSTRCASECMP(s1, s2) strcasecmp((s1), (s2))
#endif
int FCL_SNPRINTF(char *buf, unsigned long n, const char *fmt, ...);
#define FCL_MEMCPY(d, s, l)       memcpy((d), (s), (l))
#define FCL_MEMSET(b, c, l)       memset((b), (c), (l))
#define FCL_MEMCMP(s1, s2, n)     memcmp((s1), (s2), (n))
#define FCL_MEMMOVE(d, s, l)      memmove((d), (s), (l))
#define FCL_STRLEN(s1)            strlen((s1))
#define FCL_STRNCPY(s1, s2, n)    strncpy((s1), (s2), (n))
#define FCL_STRSTR(s1, s2)        strstr((s1), (s2))
#define FCL_STRNCMP(s1, s2, n)    strncmp((s1), (s2), (n))
#define FCL_STRNCAT(s1, s2, n)    strncat((s1), (s2), (n))
#define FCL_STRNCASECMP(s1, s2, n) strncasecmp((s1), (s2), (n))
#endif

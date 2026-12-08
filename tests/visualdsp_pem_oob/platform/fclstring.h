/* Declarations for the Fusion C library string entry points that
 * IDE/VisualDSP/user_settings.h maps wolfSSL's XSTR* and XMEM* macros onto.
 *
 * FCL_STRSTR is the unbounded search (C strstr): it stops at a zero byte and
 * has no length argument. The settings file defines
 * XSTRNSTR(s1, s2, n) as FCL_STRSTR((s1), (s2)), so the length is discarded
 * before this function is called. Implementations live in fcl_stubs.c.
 */
#ifndef VISUALDSP_TEST_FCLSTRING_H
#define VISUALDSP_TEST_FCLSTRING_H

#include <stddef.h>

char *FCL_STRSTR(const char *s1, const char *s2);
size_t FCL_STRLEN(const char *s1);
char *FCL_STRNCPY(char *s1, const char *s2, size_t n);
int FCL_STRNCMP(const char *s1, const char *s2, size_t n);
char *FCL_STRNCAT(char *s1, const char *s2, size_t n);
int FCL_STRNCASECMP(const char *s1, const char *s2, size_t n);
int FCL_SNPRINTF(char *s, size_t n, const char *fmt, ...);
int FCL_PRINTF(const char *fmt, ...);

void *FCL_MEMCPY(void *d, const void *s, size_t n);
void *FCL_MEMSET(void *b, int c, size_t n);
int FCL_MEMCMP(const void *s1, const void *s2, size_t n);
void *FCL_MEMMOVE(void *d, const void *s, size_t n);

/* STRING_USER suppresses the defaults in wolfssl/wolfcrypt/types.h.
 * The VisualDSP settings file does not replace these two, but asn.c still
 * calls them while parsing PEM. Map them to the bounded C equivalents.
 */
#ifndef XSTRCMP
#define XSTRCMP(s1, s2) FCL_STRCMP((s1), (s2))
#endif
#ifndef XSTRCASECMP
#define XSTRCASECMP(s1, s2) FCL_STRCASECMP((s1), (s2))
#endif

int FCL_STRCMP(const char *s1, const char *s2);
int FCL_STRCASECMP(const char *s1, const char *s2);

#endif

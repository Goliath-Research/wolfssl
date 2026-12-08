/* Fusion C library stand-ins used by IDE/VisualDSP/user_settings.h.
 *
 * FCL_STRSTR follows the C strstr contract: scan a zero-terminated string and
 * ignore any caller length. That is the function the VisualDSP XSTRNSTR macro
 * calls. The other helpers are the bounded or sized C library operations the
 * same settings file already maps onto FCL_STRNCPY, FCL_MEMCPY, and so on.
 * Heap hooks are the BLACKFIN_BUILD XMALLOC overrides in that file.
 */
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "fclstring.h"
#include "fcltime.h"

char *FCL_STRSTR(const char *s1, const char *s2)
{
    size_t nlen;
    size_t i;

    if (s1 == NULL || s2 == NULL)
        return NULL;

    nlen = strlen(s2);
    if (nlen == 0)
        return (char *)s1;

    for (; *s1 != '\0'; s1++) {
        for (i = 0; i < nlen; i++) {
            if (s1[i] == '\0' || s1[i] != s2[i])
                break;
        }
        if (i == nlen)
            return (char *)s1;
    }
    return NULL;
}

size_t FCL_STRLEN(const char *s1)
{
    return strlen(s1);
}

char *FCL_STRNCPY(char *s1, const char *s2, size_t n)
{
    return strncpy(s1, s2, n);
}

int FCL_STRNCMP(const char *s1, const char *s2, size_t n)
{
    return strncmp(s1, s2, n);
}

char *FCL_STRNCAT(char *s1, const char *s2, size_t n)
{
    return strncat(s1, s2, n);
}

int FCL_STRNCASECMP(const char *s1, const char *s2, size_t n)
{
    return strncasecmp(s1, s2, n);
}

int FCL_STRCMP(const char *s1, const char *s2)
{
    return strcmp(s1, s2);
}

int FCL_STRCASECMP(const char *s1, const char *s2)
{
    return strcasecmp(s1, s2);
}

int FCL_SNPRINTF(char *s, size_t n, const char *fmt, ...)
{
    va_list ap;
    int ret;

    va_start(ap, fmt);
    ret = vsnprintf(s, n, fmt, ap);
    va_end(ap);
    return ret;
}

int FCL_PRINTF(const char *fmt, ...)
{
    va_list ap;
    int ret;

    va_start(ap, fmt);
    ret = vfprintf(stdout, fmt, ap);
    va_end(ap);
    return ret;
}

void *FCL_MEMCPY(void *d, const void *s, size_t n)
{
    return memcpy(d, s, n);
}

void *FCL_MEMSET(void *b, int c, size_t n)
{
    return memset(b, c, n);
}

int FCL_MEMCMP(const void *s1, const void *s2, size_t n)
{
    return memcmp(s1, s2, n);
}

void *FCL_MEMMOVE(void *d, const void *s, size_t n)
{
    return memmove(d, s, n);
}

void *fclMalloc(unsigned int size)
{
    return malloc(size);
}

void fclFree(void *memoryPointer)
{
    free(memoryPointer);
}

void *fclRealloc(void *memoryPointer, unsigned int size)
{
    return realloc(memoryPointer, size);
}

void *FCL_MALLOC(size_t n)
{
    return malloc(n);
}

void FCL_FREE(void *p)
{
    free(p);
}

void *FCL_REALLOC(void *p, size_t n)
{
    return realloc(p, n);
}

int FCL_ATOI(const char *s)
{
    return atoi(s);
}

fclTime_t fclTime(fclTime_t *tod)
{
    if (tod != NULL)
        *tod = 0;
    return 0;
}

char *fclCtime(const fclTime_t *tod)
{
    (void)tod;
    return (char *)"Thu Jan  1 00:00:00 1970\n";
}

/* PemToDer references this from the encrypted-key branch under OPENSSL_EXTRA.
 * The real definition lives in src/ssl_err.c, which is compiled only as part
 * of src/ssl.c. These tests do not use encrypted keys. The stub does not
 * parse PEM; it only satisfies the link.
 */
void wolfSSL_ERR_put_error(int lib, int fun, int err, const char *file, int line)
{
    (void)lib;
    (void)fun;
    (void)err;
    (void)file;
    (void)line;
}

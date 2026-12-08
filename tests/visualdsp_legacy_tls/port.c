/* Host implementations of the C library names IDE/VisualDSP/user_settings.h
 * requires. Memory and time behave as the C library; they do not implement
 * TLS. */
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

typedef time_t fclTime_t;

fclTime_t fclTime(fclTime_t *tod)
{
    return time(tod);
}

char *fclCtime(const fclTime_t *tod)
{
    return ctime(tod);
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

int FCL_PRINTF(const char *fmt, ...)
{
    va_list ap;
    int n;

    va_start(ap, fmt);
    n = vprintf(fmt, ap);
    va_end(ap);
    return n;
}

int FCL_SNPRINTF(char *buf, unsigned long n, const char *fmt, ...)
{
    va_list ap;
    int r;

    va_start(ap, fmt);
    r = vsnprintf(buf, n, fmt, ap);
    va_end(ap);
    return r;
}

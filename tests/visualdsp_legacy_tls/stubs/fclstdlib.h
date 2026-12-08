#ifndef FCLSTDLIB_H
#define FCLSTDLIB_H
#include <stdlib.h>
#define FCL_MALLOC(n)     malloc((n))
#define FCL_FREE(p)       free((p))
#define FCL_REALLOC(p, n) realloc((p), (n))
#define FCL_ATOI(s)       atoi((s))
#endif

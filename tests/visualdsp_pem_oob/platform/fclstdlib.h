/* Test stand-in for the Fusion heap header included by
 * IDE/VisualDSP/user_settings.h. That file maps XMALLOC to FCL_MALLOC before
 * the Blackfin block maps it again to fclMalloc. Both names are provided.
 */
#ifndef VISUALDSP_TEST_FCLSTDLIB_H
#define VISUALDSP_TEST_FCLSTDLIB_H

#include <stddef.h>

void *FCL_MALLOC(size_t n);
void FCL_FREE(void *p);
void *FCL_REALLOC(void *p, size_t n);
int FCL_ATOI(const char *s);

#endif

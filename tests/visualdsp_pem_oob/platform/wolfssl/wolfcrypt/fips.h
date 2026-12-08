/* The plain wolfSSL tree does not ship wolfcrypt/src/fips.c or fips.h.
 * IDE/VisualDSP/user_settings.h still defines HAVE_FIPS version 2, and the
 * public crypto headers include this file. The PEM parser path under test
 * does not call the FIPS module. This empty header only satisfies the include.
 */
#ifndef WOLF_CRYPT_FIPS_H
#define WOLF_CRYPT_FIPS_H
#endif

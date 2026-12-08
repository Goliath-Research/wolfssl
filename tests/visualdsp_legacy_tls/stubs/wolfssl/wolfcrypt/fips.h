/* The VisualDSP settings set HAVE_FIPS 2, and wolfssl/wolfcrypt/random.h
 * includes this header whenever that version is set. The certified FIPS
 * module is not in this tree. This stand-in supplies the include and does
 * not change protocol selection. */
#ifndef WOLF_CRYPT_FIPS_H
#define WOLF_CRYPT_FIPS_H
#endif

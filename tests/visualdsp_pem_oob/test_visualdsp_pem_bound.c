/* Bounds tests for PEM search under IDE/VisualDSP/user_settings.h.
 *
 * That file defines STRING_USER and
 *     #define XSTRNSTR(s1,s2,n) FCL_STRSTR((s1),(s2))
 * so PemToDer's header and footer scans ignore the caller length. These tests
 * pass a pointer and an exact length with no trailing zero inside that length.
 * Markers that exist only past the length must not be decoded.
 *
 * The tests fail while that macro is in place and pass once XSTRNSTR stops at
 * the given length (and the bounded helper is compiled under STRING_USER).
 *
 * A placeholder body of the four bytes 0x01 0x02 0x03 0x04 is used. It is not
 * a certificate or a key.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/asn_public.h>
#include <wolfssl/wolfcrypt/wc_port.h>
#include <wolfssl/wolfcrypt/error-crypt.h>

#ifndef STRING_USER
#error VisualDSP user_settings.h did not define STRING_USER
#endif

/* "AQIDBA==" is the base64 form of the four placeholder bytes. */
static const unsigned char kPlaceholder[4] = { 0x01, 0x02, 0x03, 0x04 };

static int is_placeholder(const unsigned char *der, int derSz)
{
    return derSz == (int)sizeof(kPlaceholder) &&
           memcmp(der, kPlaceholder, sizeof(kPlaceholder)) == 0;
}

static void build_pem(char *out, size_t outSz, const char *begin, const char *end)
{
    int n;

    n = snprintf(out, outSz,
                 "%s\n"
                 "AQIDBA==\n"
                 "%s\n",
                 begin, end);
    if (n < 0 || (size_t)n >= outSz) {
        fprintf(stderr, "PEM fixture does not fit\n");
        exit(2);
    }
}

/* Copy a claimed prefix and a following poison region into one allocation.
 * The length returned to the caller is only the prefix. The poison bytes,
 * including their terminating zero, sit past that length.
 */
static unsigned char *join_past(const void *claimed, size_t claimedSz,
                                const char *past, size_t *outClaimed)
{
    size_t pastSz = strlen(past) + 1;
    unsigned char *buf = (unsigned char *)malloc(claimedSz + pastSz);

    if (buf == NULL) {
        fprintf(stderr, "out of memory\n");
        exit(2);
    }
    memset(buf, 'B', claimedSz);
    if (claimed != NULL && claimedSz > 0)
        memcpy(buf, claimed, claimedSz);
    memcpy(buf + claimedSz, past, pastSz);
    *outClaimed = claimedSz;
    return buf;
}

static int fail_if_decoded(const char *name, int derSz, const unsigned char *der)
{
    if (derSz >= 0) {
        printf("FAIL %s: parser accepted %d bytes past the stated length\n",
               name, derSz);
        if (is_placeholder(der, derSz))
            printf("     those bytes are the placeholder that lives past the length\n");
        return 1;
    }
    printf("PASS %s (rejected with %d)\n", name, derSz);
    return 0;
}

static int test_xstrnstr_stops_at_length(void)
{
    char buf[64];
    char *hit;

    memset(buf, 'A', sizeof(buf));
    memcpy(buf + 40, "NEEDLE", 6);
    buf[46] = '\0';

    hit = XSTRNSTR(buf, "NEEDLE", 32);
    if (hit != NULL) {
        printf("FAIL test_xstrnstr_stops_at_length: match at offset %ld\n",
               (long)(hit - buf));
        return 1;
    }
    printf("PASS test_xstrnstr_stops_at_length\n");
    return 0;
}

static int test_cert_inside_length(void)
{
    char pem[128];
    unsigned char der[32];
    int derSz;
    int pemSz;

    build_pem(pem, sizeof(pem),
              "-----BEGIN CERTIFICATE-----",
              "-----END CERTIFICATE-----");
    pemSz = (int)strlen(pem);

    memset(der, 0, sizeof(der));
    derSz = wc_CertPemToDer((const unsigned char *)pem, pemSz,
                            der, (int)sizeof(der), CERT_TYPE);
    if (!is_placeholder(der, derSz)) {
        printf("FAIL test_cert_inside_length: in-range PEM was not decoded (%d)\n",
               derSz);
        return 1;
    }
    printf("PASS test_cert_inside_length\n");
    return 0;
}

static int test_cert_header_past_length(void)
{
    char poison[128];
    unsigned char der[32];
    unsigned char *buf;
    size_t claimed;
    int derSz;

    build_pem(poison, sizeof(poison),
              "-----BEGIN CERTIFICATE-----",
              "-----END CERTIFICATE-----");
    buf = join_past(NULL, 32, poison, &claimed);

    memset(der, 0, sizeof(der));
    derSz = wc_CertPemToDer(buf, (int)claimed, der, (int)sizeof(der), CERT_TYPE);
    free(buf);
    return fail_if_decoded("test_cert_header_past_length", derSz, der);
}

static int test_cert_footer_past_length(void)
{
    static const char claimed[] = "-----BEGIN CERTIFICATE-----\nAQID";
    static const char past[] = "BA==\n-----END CERTIFICATE-----\n";
    unsigned char der[32];
    unsigned char *buf;
    size_t claimedSz;
    int derSz;

    buf = join_past(claimed, sizeof(claimed) - 1, past, &claimedSz);
    memset(der, 0, sizeof(der));
    derSz = wc_CertPemToDer(buf, (int)claimedSz, der, (int)sizeof(der), CERT_TYPE);
    free(buf);
    return fail_if_decoded("test_cert_footer_past_length", derSz, der);
}

static int test_pem_to_der_cert_past_length(void)
{
    char poison[128];
    unsigned char *buf;
    size_t claimed;
    DerBuffer *der = NULL;
    int ret;
    int decoded = 0;

    build_pem(poison, sizeof(poison),
              "-----BEGIN CERTIFICATE-----",
              "-----END CERTIFICATE-----");
    buf = join_past(NULL, 32, poison, &claimed);
    ret = wc_PemToDer(buf, (long)claimed, CERT_TYPE, &der, NULL, NULL, NULL);
    if (ret == 0 && der != NULL) {
        decoded = is_placeholder(der->buffer, (int)der->length) ? (int)der->length : 1;
        ret = decoded;
    }
    wc_FreeDer(&der);
    free(buf);
    return fail_if_decoded("test_pem_to_der_cert_past_length", ret, kPlaceholder);
}

static int test_key_header_past_length(void)
{
    char poison[160];
    unsigned char der[32];
    unsigned char *buf;
    size_t claimed;
    int derSz;

    build_pem(poison, sizeof(poison),
              "-----BEGIN RSA PRIVATE KEY-----",
              "-----END RSA PRIVATE KEY-----");
    buf = join_past(NULL, 32, poison, &claimed);
    memset(der, 0, sizeof(der));
    derSz = wc_KeyPemToDer(buf, (int)claimed, der, (int)sizeof(der), NULL);
    free(buf);
    return fail_if_decoded("test_key_header_past_length", derSz, der);
}

static int test_key_footer_past_length(void)
{
    static const char claimed[] = "-----BEGIN RSA PRIVATE KEY-----\nAQID";
    static const char past[] = "BA==\n-----END RSA PRIVATE KEY-----\n";
    unsigned char der[32];
    unsigned char *buf;
    size_t claimedSz;
    int derSz;

    buf = join_past(claimed, sizeof(claimed) - 1, past, &claimedSz);
    memset(der, 0, sizeof(der));
    derSz = wc_KeyPemToDer(buf, (int)claimedSz, der, (int)sizeof(der), NULL);
    free(buf);
    return fail_if_decoded("test_key_footer_past_length", derSz, der);
}

static int test_pubkey_header_past_length(void)
{
    char poison[128];
    unsigned char der[32];
    unsigned char *buf;
    size_t claimed;
    int derSz;

    build_pem(poison, sizeof(poison),
              "-----BEGIN PUBLIC KEY-----",
              "-----END PUBLIC KEY-----");
    buf = join_past(NULL, 32, poison, &claimed);
    memset(der, 0, sizeof(der));
    derSz = wc_PubKeyPemToDer(buf, (int)claimed, der, (int)sizeof(der));
    free(buf);
    return fail_if_decoded("test_pubkey_header_past_length", derSz, der);
}

static int test_crl_header_past_length(void)
{
    char poison[128];
    unsigned char *buf;
    size_t claimed;
    DerBuffer *der = NULL;
    int ret;

    build_pem(poison, sizeof(poison),
              "-----BEGIN X509 CRL-----",
              "-----END X509 CRL-----");
    buf = join_past(NULL, 32, poison, &claimed);
    ret = wc_PemToDer(buf, (long)claimed, CRL_TYPE, &der, NULL, NULL, NULL);
    if (ret == 0 && der != NULL)
        ret = (int)der->length;
    wc_FreeDer(&der);
    free(buf);
    return fail_if_decoded("test_crl_header_past_length", ret, kPlaceholder);
}

static int test_dh_params_header_past_length(void)
{
    char poison[160];
    unsigned char *buf;
    size_t claimed;
    DerBuffer *der = NULL;
    int ret;

    build_pem(poison, sizeof(poison),
              "-----BEGIN DH PARAMETERS-----",
              "-----END DH PARAMETERS-----");
    buf = join_past(NULL, 32, poison, &claimed);
    ret = wc_PemToDer(buf, (long)claimed, DH_PARAM_TYPE, &der, NULL, NULL, NULL);
    if (ret == 0 && der != NULL)
        ret = (int)der->length;
    wc_FreeDer(&der);
    free(buf);
    return fail_if_decoded("test_dh_params_header_past_length", ret, kPlaceholder);
}

/* Same shape as wolfssl_read_file_static: the file is read into a buffer of
 * exactly the file size, with no extra zero byte. A truncated PEM must be
 * rejected without reading past that allocation.
 */
static int test_file_load_truncated_pem(void)
{
    const char *path = "tests/visualdsp_pem_oob/truncated_cert.pem";
    const char *body = "-----BEGIN CERTIFICATE-----\nAQID";
    unsigned char *buf = NULL;
    size_t bufLen = 0;
    unsigned char der[32];
    FILE *f;
    int derSz;
    int ret;

    f = fopen(path, "wb");
    if (f == NULL) {
        printf("FAIL test_file_load_truncated_pem: cannot write %s\n", path);
        return 1;
    }
    if (fwrite(body, 1, strlen(body), f) != strlen(body)) {
        fclose(f);
        printf("FAIL test_file_load_truncated_pem: short write\n");
        return 1;
    }
    fclose(f);

    ret = wc_FileLoad(path, &buf, &bufLen, NULL);
    remove(path);
    if (ret != 0 || buf == NULL || bufLen != strlen(body)) {
        printf("FAIL test_file_load_truncated_pem: wc_FileLoad ret=%d len=%zu\n",
               ret, bufLen);
        fclFree(buf);
        return 1;
    }

    memset(der, 0, sizeof(der));
    derSz = wc_CertPemToDer(buf, (int)bufLen, der, (int)sizeof(der), CERT_TYPE);
    fclFree(buf);
    return fail_if_decoded("test_file_load_truncated_pem", derSz, der);
}

int main(void)
{
    int failed = 0;

    failed |= test_cert_inside_length();
    failed |= test_xstrnstr_stops_at_length();
    failed |= test_cert_header_past_length();
    failed |= test_cert_footer_past_length();
    failed |= test_pem_to_der_cert_past_length();
    failed |= test_key_header_past_length();
    failed |= test_key_footer_past_length();
    failed |= test_pubkey_header_past_length();
    failed |= test_crl_header_past_length();
    failed |= test_dh_params_header_past_length();
    fflush(stdout);
    /* Reads past the exact file allocation when the search is unbounded. */
    failed |= test_file_load_truncated_pem();

    if (failed)
        printf("visualdsp PEM bound tests FAILED\n");
    else
        printf("visualdsp PEM bound tests passed\n");
    return failed ? 1 : 0;
}

/* rsa_dispatch.c: the tables for RSA key generation (rsa_gen.go) and
 * RSA-OAEP (rsa_oaep.go). The key managers' own tables are in dispatch.c. */
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include "dispatch_abi_compat.h"

const OSSL_PARAM gofips_rsa_gen_settable_tbl[] = {
    {OSSL_PKEY_PARAM_RSA_BITS, OSSL_PARAM_UNSIGNED_INTEGER, NULL, sizeof(size_t), 0},
    {OSSL_PKEY_PARAM_RSA_PRIMES, OSSL_PARAM_UNSIGNED_INTEGER, NULL, sizeof(size_t), 0},
    {OSSL_PKEY_PARAM_RSA_E, OSSL_PARAM_UNSIGNED_INTEGER, NULL, 0, 0},
    {"pubexp", OSSL_PARAM_UNSIGNED_INTEGER, NULL, 0, 0},
    {NULL, 0, NULL, 0, 0},
};

extern void *gofips_rsa_oaep_newctx(void *provctx);
extern void gofips_rsa_oaep_freectx(void *ctx);
extern void *gofips_rsa_oaep_dupctx(void *ctx);
extern int gofips_rsa_oaep_encrypt_init(void *ctx, void *provkey, const OSSL_PARAM params[]);
extern int gofips_rsa_oaep_encrypt(void *ctx, unsigned char *out, size_t *outlen, size_t outsize, const unsigned char *in, size_t inlen);
extern int gofips_rsa_oaep_decrypt_init(void *ctx, void *provkey, const OSSL_PARAM params[]);
extern int gofips_rsa_oaep_decrypt(void *ctx, unsigned char *out, size_t *outlen, size_t outsize, const unsigned char *in, size_t inlen);
extern int gofips_rsa_oaep_set_ctx_params(void *ctx, const OSSL_PARAM params[]);
extern int gofips_rsa_oaep_get_ctx_params(void *ctx, OSSL_PARAM params[]);
extern const OSSL_PARAM *gofips_rsa_oaep_settable_ctx_params(void *ctx, void *provctx);
extern const OSSL_PARAM *gofips_rsa_oaep_gettable_ctx_params(void *ctx, void *provctx);

const OSSL_PARAM gofips_rsa_oaep_settable_tbl[] = {
    {OSSL_ASYM_CIPHER_PARAM_PAD_MODE, OSSL_PARAM_UTF8_STRING, NULL, 0, 0},
    {OSSL_ASYM_CIPHER_PARAM_OAEP_DIGEST, OSSL_PARAM_UTF8_STRING, NULL, 0, 0},
    {OSSL_ASYM_CIPHER_PARAM_OAEP_DIGEST_PROPS, OSSL_PARAM_UTF8_STRING, NULL, 0, 0},
    {OSSL_ASYM_CIPHER_PARAM_MGF1_DIGEST, OSSL_PARAM_UTF8_STRING, NULL, 0, 0},
    {OSSL_ASYM_CIPHER_PARAM_MGF1_DIGEST_PROPS, OSSL_PARAM_UTF8_STRING, NULL, 0, 0},
    {OSSL_ASYM_CIPHER_PARAM_OAEP_LABEL, OSSL_PARAM_OCTET_STRING, NULL, 0, 0},
    {NULL, 0, NULL, 0, 0},
};

const OSSL_PARAM gofips_rsa_oaep_gettable_tbl[] = {
    {OSSL_ASYM_CIPHER_PARAM_PAD_MODE, OSSL_PARAM_UTF8_STRING, NULL, 0, 0},
    {OSSL_ASYM_CIPHER_PARAM_OAEP_DIGEST, OSSL_PARAM_UTF8_STRING, NULL, 0, 0},
    {OSSL_ASYM_CIPHER_PARAM_MGF1_DIGEST, OSSL_PARAM_UTF8_STRING, NULL, 0, 0},
    {OSSL_ASYM_CIPHER_PARAM_OAEP_LABEL, OSSL_PARAM_OCTET_PTR, NULL, 0, 0},
    {NULL, 0, NULL, 0, 0},
};

static const OSSL_DISPATCH gofips_rsa_oaep_dispatch[] = {
    {OSSL_FUNC_ASYM_CIPHER_NEWCTX, (OSSL_FUNC)gofips_rsa_oaep_newctx},
    {OSSL_FUNC_ASYM_CIPHER_FREECTX, (OSSL_FUNC)gofips_rsa_oaep_freectx},
    {OSSL_FUNC_ASYM_CIPHER_DUPCTX, (OSSL_FUNC)gofips_rsa_oaep_dupctx},
    {OSSL_FUNC_ASYM_CIPHER_ENCRYPT_INIT, (OSSL_FUNC)gofips_rsa_oaep_encrypt_init},
    {OSSL_FUNC_ASYM_CIPHER_ENCRYPT, (OSSL_FUNC)gofips_rsa_oaep_encrypt},
    {OSSL_FUNC_ASYM_CIPHER_DECRYPT_INIT, (OSSL_FUNC)gofips_rsa_oaep_decrypt_init},
    {OSSL_FUNC_ASYM_CIPHER_DECRYPT, (OSSL_FUNC)gofips_rsa_oaep_decrypt},
    {OSSL_FUNC_ASYM_CIPHER_SET_CTX_PARAMS, (OSSL_FUNC)gofips_rsa_oaep_set_ctx_params},
    {OSSL_FUNC_ASYM_CIPHER_GET_CTX_PARAMS, (OSSL_FUNC)gofips_rsa_oaep_get_ctx_params},
    {OSSL_FUNC_ASYM_CIPHER_SETTABLE_CTX_PARAMS, (OSSL_FUNC)gofips_rsa_oaep_settable_ctx_params},
    {OSSL_FUNC_ASYM_CIPHER_GETTABLE_CTX_PARAMS, (OSSL_FUNC)gofips_rsa_oaep_gettable_ctx_params},
    {0, NULL},
};

const OSSL_ALGORITHM gofips_asym_cipher_algorithms[] = {
    {"RSA:rsaEncryption:1.2.840.113549.1.1.1", "provider=gofips,fips=yes", gofips_rsa_oaep_dispatch,
     "RSA-OAEP with SHA-2 or SHA-3 (Go Cryptographic Module v1.0.0, CMVP #5247)"},
    {NULL, NULL, NULL, NULL},
};

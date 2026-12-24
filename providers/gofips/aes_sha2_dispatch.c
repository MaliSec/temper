/* Dispatch tables for aesmodes.go (AES-CBC, AES-CTR), AES-192-GCM and
 * sha2_short.go. dispatch.c lists them in the algorithm tables. */
#include <stddef.h>
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include "dispatch_abi_compat.h"

/* ---- AES-CBC and AES-CTR ---- */

extern void *gofips_aesmode_newctx(int ctr, int keylen);
extern void gofips_aesmode_freectx(void *cctx);
extern void *gofips_aesmode_dupctx(void *cctx);
extern int gofips_aesmode_encrypt_init(void *cctx, const unsigned char *key, size_t keylen, const unsigned char *iv, size_t ivlen, const OSSL_PARAM params[]);
extern int gofips_aesmode_decrypt_init(void *cctx, const unsigned char *key, size_t keylen, const unsigned char *iv, size_t ivlen, const OSSL_PARAM params[]);
extern int gofips_aesmode_update(void *cctx, unsigned char *out, size_t *outl, size_t outsize, const unsigned char *in, size_t inl);
extern int gofips_aesmode_final(void *cctx, unsigned char *out, size_t *outl, size_t outsize);
extern int gofips_aesmode_cipher(void *cctx, unsigned char *out, size_t *outl, size_t outsize, const unsigned char *in, size_t inl);
extern int gofips_aesmode_get_params(int ctr, int keylen, OSSL_PARAM params[]);
extern int gofips_aesmode_get_ctx_params(void *cctx, OSSL_PARAM params[]);
extern int gofips_aesmode_set_ctx_params(void *cctx, const OSSL_PARAM params[]);
extern const OSSL_PARAM *gofips_aesmode_gettable_params(void *provctx);
extern const OSSL_PARAM *gofips_aesmode_gettable_ctx_params(void *cctx, void *provctx);
extern const OSSL_PARAM *gofips_aesmode_settable_ctx_params(void *cctx, void *provctx);

#define P_UINT(key) {key, OSSL_PARAM_UNSIGNED_INTEGER, NULL, 0, OSSL_PARAM_UNMODIFIED}
#define P_OCTETS(key) {key, OSSL_PARAM_OCTET_STRING, NULL, 0, OSSL_PARAM_UNMODIFIED}
#define P_END {NULL, 0, NULL, 0, 0}

const OSSL_PARAM gofips_aesmode_gettable_params_tbl[] = {
    P_UINT(OSSL_CIPHER_PARAM_MODE), P_UINT(OSSL_CIPHER_PARAM_KEYLEN),
    P_UINT(OSSL_CIPHER_PARAM_IVLEN), P_UINT(OSSL_CIPHER_PARAM_BLOCK_SIZE), P_END};
const OSSL_PARAM gofips_aesmode_gettable_ctx_params_tbl[] = {
    P_UINT(OSSL_CIPHER_PARAM_KEYLEN), P_UINT(OSSL_CIPHER_PARAM_IVLEN),
    P_UINT(OSSL_CIPHER_PARAM_PADDING), P_UINT(OSSL_CIPHER_PARAM_NUM),
    P_OCTETS(OSSL_CIPHER_PARAM_IV), P_OCTETS(OSSL_CIPHER_PARAM_UPDATED_IV), P_END};
const OSSL_PARAM gofips_aesmode_settable_ctx_params_tbl[] = {
    P_UINT(OSSL_CIPHER_PARAM_PADDING), P_UINT(OSSL_CIPHER_PARAM_KEYLEN),
    P_UINT(OSSL_CIPHER_PARAM_NUM), P_END};

#define AESMODE(name, ctr, bits) \
    static void *name##_newctx(void *provctx) { (void)provctx; return gofips_aesmode_newctx(ctr, bits / 8); } \
    static int name##_get_params(OSSL_PARAM params[]) { return gofips_aesmode_get_params(ctr, bits / 8, params); } \
    const OSSL_DISPATCH gofips_##name##_dispatch[] = { \
        {OSSL_FUNC_CIPHER_NEWCTX, (OSSL_FUNC)name##_newctx}, \
        {OSSL_FUNC_CIPHER_FREECTX, (OSSL_FUNC)gofips_aesmode_freectx}, \
        {OSSL_FUNC_CIPHER_DUPCTX, (OSSL_FUNC)gofips_aesmode_dupctx}, \
        {OSSL_FUNC_CIPHER_ENCRYPT_INIT, (OSSL_FUNC)gofips_aesmode_encrypt_init}, \
        {OSSL_FUNC_CIPHER_DECRYPT_INIT, (OSSL_FUNC)gofips_aesmode_decrypt_init}, \
        {OSSL_FUNC_CIPHER_UPDATE, (OSSL_FUNC)gofips_aesmode_update}, \
        {OSSL_FUNC_CIPHER_FINAL, (OSSL_FUNC)gofips_aesmode_final}, \
        {OSSL_FUNC_CIPHER_CIPHER, (OSSL_FUNC)gofips_aesmode_cipher}, \
        {OSSL_FUNC_CIPHER_GET_PARAMS, (OSSL_FUNC)name##_get_params}, \
        {OSSL_FUNC_CIPHER_GET_CTX_PARAMS, (OSSL_FUNC)gofips_aesmode_get_ctx_params}, \
        {OSSL_FUNC_CIPHER_SET_CTX_PARAMS, (OSSL_FUNC)gofips_aesmode_set_ctx_params}, \
        {OSSL_FUNC_CIPHER_GETTABLE_PARAMS, (OSSL_FUNC)gofips_aesmode_gettable_params}, \
        {OSSL_FUNC_CIPHER_GETTABLE_CTX_PARAMS, (OSSL_FUNC)gofips_aesmode_gettable_ctx_params}, \
        {OSSL_FUNC_CIPHER_SETTABLE_CTX_PARAMS, (OSSL_FUNC)gofips_aesmode_settable_ctx_params}, \
        {0, NULL}, \
    }

AESMODE(cbc128, 0, 128);
AESMODE(cbc192, 0, 192);
AESMODE(cbc256, 0, 256);
AESMODE(ctr128, 1, 128);
AESMODE(ctr192, 1, 192);
AESMODE(ctr256, 1, 256);

/* ---- SHA-224, SHA-512/224, SHA-512/256 ---- */

extern void *gofips_sha2short_newctx(int variant);
extern int gofips_sha2short_init(void *dctx, const OSSL_PARAM params[]);
extern int gofips_sha2short_update(void *dctx, const unsigned char *in, size_t inl);
extern int gofips_sha2short_final(void *dctx, unsigned char *out, size_t *outl, size_t outsz);
extern void *gofips_sha2short_dupctx(void *src);
extern void gofips_sha2short_freectx(void *dctx);
extern int gofips_sha2short_get_params(int variant, OSSL_PARAM params[]);

#define SHA2SHORT(name, variant) \
    static void *name##_newctx(void *provctx) { (void)provctx; return gofips_sha2short_newctx(variant); } \
    static int name##_get_params(OSSL_PARAM params[]) { return gofips_sha2short_get_params(variant, params); } \
    const OSSL_DISPATCH gofips_##name##_dispatch[] = { \
        {OSSL_FUNC_DIGEST_NEWCTX, (OSSL_FUNC)name##_newctx}, \
        {OSSL_FUNC_DIGEST_INIT, (OSSL_FUNC)gofips_sha2short_init}, \
        {OSSL_FUNC_DIGEST_UPDATE, (OSSL_FUNC)gofips_sha2short_update}, \
        {OSSL_FUNC_DIGEST_FINAL, (OSSL_FUNC)gofips_sha2short_final}, \
        {OSSL_FUNC_DIGEST_DUPCTX, (OSSL_FUNC)gofips_sha2short_dupctx}, \
        {OSSL_FUNC_DIGEST_FREECTX, (OSSL_FUNC)gofips_sha2short_freectx}, \
        {OSSL_FUNC_DIGEST_GET_PARAMS, (OSSL_FUNC)name##_get_params}, \
        {0, NULL}, \
    }

SHA2SHORT(sha224, 224);
SHA2SHORT(sha512_224, 512224);
SHA2SHORT(sha512_256, 512256);

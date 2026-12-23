/* dispatch_cmac_kdf.c: dispatch tables for CMAC and KBKDF (cmac.go) and
 * cSHAKE (cshake.go). dispatch.c registers them.
 */
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include "dispatch_abi_compat.h"

/* CMAC */
extern void *gofips_cmac_newctx(void *provctx);
extern void *gofips_cmac_dupctx(void *src);
extern void gofips_cmac_freectx(void *mctx);
extern int gofips_cmac_init(void *mctx, const unsigned char *key, size_t keylen, const OSSL_PARAM params[]);
extern int gofips_cmac_update(void *mctx, const unsigned char *in, size_t inl);
extern int gofips_cmac_final(void *mctx, unsigned char *out, size_t *outl, size_t outsz);
extern int gofips_cmac_get_ctx_params(void *mctx, OSSL_PARAM params[]);
extern int gofips_cmac_set_ctx_params(void *mctx, const OSSL_PARAM params[]);
extern const OSSL_PARAM *gofips_cmac_gettable_ctx_params(void *mctx, void *provctx);
extern const OSSL_PARAM *gofips_cmac_settable_ctx_params(void *mctx, void *provctx);

const OSSL_PARAM gofips_cmac_settable_ctx_params_tbl[] = {
    {OSSL_MAC_PARAM_CIPHER, OSSL_PARAM_UTF8_STRING, NULL, 0, 0},
    {OSSL_MAC_PARAM_PROPERTIES, OSSL_PARAM_UTF8_STRING, NULL, 0, 0},
    {OSSL_MAC_PARAM_KEY, OSSL_PARAM_OCTET_STRING, NULL, 0, 0},
    {OSSL_MAC_PARAM_SIZE, OSSL_PARAM_UNSIGNED_INTEGER, NULL, 0, 0},
    {NULL, 0, NULL, 0, 0},
};

const OSSL_PARAM gofips_cmac_gettable_ctx_params_tbl[] = {
    {OSSL_MAC_PARAM_SIZE, OSSL_PARAM_UNSIGNED_INTEGER, NULL, 0, 0},
    {OSSL_MAC_PARAM_BLOCK_SIZE, OSSL_PARAM_UNSIGNED_INTEGER, NULL, 0, 0},
    {NULL, 0, NULL, 0, 0},
};

const OSSL_DISPATCH gofips_cmac_dispatch[] = {
    {OSSL_FUNC_MAC_NEWCTX, (OSSL_FUNC)gofips_cmac_newctx},
    {OSSL_FUNC_MAC_DUPCTX, (OSSL_FUNC)gofips_cmac_dupctx},
    {OSSL_FUNC_MAC_FREECTX, (OSSL_FUNC)gofips_cmac_freectx},
    {OSSL_FUNC_MAC_INIT, (OSSL_FUNC)gofips_cmac_init},
    {OSSL_FUNC_MAC_UPDATE, (OSSL_FUNC)gofips_cmac_update},
    {OSSL_FUNC_MAC_FINAL, (OSSL_FUNC)gofips_cmac_final},
    {OSSL_FUNC_MAC_GET_CTX_PARAMS, (OSSL_FUNC)gofips_cmac_get_ctx_params},
    {OSSL_FUNC_MAC_SET_CTX_PARAMS, (OSSL_FUNC)gofips_cmac_set_ctx_params},
    {OSSL_FUNC_MAC_GETTABLE_CTX_PARAMS, (OSSL_FUNC)gofips_cmac_gettable_ctx_params},
    {OSSL_FUNC_MAC_SETTABLE_CTX_PARAMS, (OSSL_FUNC)gofips_cmac_settable_ctx_params},
    {0, NULL},
};

/* KBKDF */
extern void *gofips_kbkdf_newctx(void *provctx);
extern void *gofips_kbkdf_dupctx(void *src);
extern void gofips_kbkdf_freectx(void *kctx);
extern void gofips_kbkdf_reset(void *kctx);
extern int gofips_kbkdf_derive(void *kctx, unsigned char *key, size_t keylen, const OSSL_PARAM params[]);
extern int gofips_kbkdf_set_ctx_params(void *kctx, const OSSL_PARAM params[]);
extern int gofips_kbkdf_get_ctx_params(void *kctx, OSSL_PARAM params[]);
extern const OSSL_PARAM *gofips_kbkdf_settable_ctx_params(void *kctx, void *provctx);
extern const OSSL_PARAM *gofips_kbkdf_gettable_ctx_params(void *kctx, void *provctx);

const OSSL_PARAM gofips_kbkdf_settable_ctx_params_tbl[] = {
    {OSSL_KDF_PARAM_INFO, OSSL_PARAM_OCTET_STRING, NULL, 0, 0},
    {OSSL_KDF_PARAM_SALT, OSSL_PARAM_OCTET_STRING, NULL, 0, 0},
    {OSSL_KDF_PARAM_KEY, OSSL_PARAM_OCTET_STRING, NULL, 0, 0},
    {OSSL_KDF_PARAM_CIPHER, OSSL_PARAM_UTF8_STRING, NULL, 0, 0},
    {OSSL_KDF_PARAM_MAC, OSSL_PARAM_UTF8_STRING, NULL, 0, 0},
    {OSSL_KDF_PARAM_MODE, OSSL_PARAM_UTF8_STRING, NULL, 0, 0},
    {OSSL_KDF_PARAM_PROPERTIES, OSSL_PARAM_UTF8_STRING, NULL, 0, 0},
    {OSSL_KDF_PARAM_KBKDF_USE_L, OSSL_PARAM_INTEGER, NULL, 0, 0},
    {OSSL_KDF_PARAM_KBKDF_USE_SEPARATOR, OSSL_PARAM_INTEGER, NULL, 0, 0},
    {"r", OSSL_PARAM_INTEGER, NULL, 0, 0}, /* OSSL_KDF_PARAM_KBKDF_R, not in 3.0 headers */
    {NULL, 0, NULL, 0, 0},
};

const OSSL_PARAM gofips_kbkdf_gettable_ctx_params_tbl[] = {
    {OSSL_KDF_PARAM_SIZE, OSSL_PARAM_UNSIGNED_INTEGER, NULL, 0, 0},
    {NULL, 0, NULL, 0, 0},
};

const OSSL_DISPATCH gofips_kbkdf_dispatch[] = {
    {OSSL_FUNC_KDF_NEWCTX, (OSSL_FUNC)gofips_kbkdf_newctx},
    {OSSL_FUNC_KDF_DUPCTX, (OSSL_FUNC)gofips_kbkdf_dupctx},
    {OSSL_FUNC_KDF_FREECTX, (OSSL_FUNC)gofips_kbkdf_freectx},
    {OSSL_FUNC_KDF_RESET, (OSSL_FUNC)gofips_kbkdf_reset},
    {OSSL_FUNC_KDF_DERIVE, (OSSL_FUNC)gofips_kbkdf_derive},
    {OSSL_FUNC_KDF_SETTABLE_CTX_PARAMS, (OSSL_FUNC)gofips_kbkdf_settable_ctx_params},
    {OSSL_FUNC_KDF_SET_CTX_PARAMS, (OSSL_FUNC)gofips_kbkdf_set_ctx_params},
    {OSSL_FUNC_KDF_GETTABLE_CTX_PARAMS, (OSSL_FUNC)gofips_kbkdf_gettable_ctx_params},
    {OSSL_FUNC_KDF_GET_CTX_PARAMS, (OSSL_FUNC)gofips_kbkdf_get_ctx_params},
    {0, NULL},
};

/* cSHAKE */
extern void *gofips_cshake_newctx(int variant);
extern void *gofips_cshake_dupctx(void *src);
extern void gofips_cshake_freectx(void *dctx);
extern int gofips_cshake_init(void *dctx, const OSSL_PARAM params[]);
extern int gofips_cshake_update(void *dctx, const unsigned char *in, size_t inl);
extern int gofips_cshake_final(void *dctx, unsigned char *out, size_t *outl, size_t outsz);
extern int gofips_cshake_get_params(int variant, OSSL_PARAM params[]);
extern int gofips_cshake_set_ctx_params(void *dctx, const OSSL_PARAM params[]);
extern int gofips_cshake_get_ctx_params(void *dctx, OSSL_PARAM params[]);
extern const OSSL_PARAM *gofips_cshake_settable_ctx_params(void *dctx, void *provctx);
extern const OSSL_PARAM *gofips_cshake_gettable_ctx_params(void *dctx, void *provctx);

const OSSL_PARAM gofips_cshake_settable_ctx_params_tbl[] = {
    {OSSL_DIGEST_PARAM_XOFLEN, OSSL_PARAM_UNSIGNED_INTEGER, NULL, 0, 0},
    {OSSL_DIGEST_PARAM_SIZE, OSSL_PARAM_UNSIGNED_INTEGER, NULL, 0, 0},
    {"function-name", OSSL_PARAM_UTF8_STRING, NULL, 0, 0}, /* 4.0 headers name these two */
    {"customization", OSSL_PARAM_UTF8_STRING, NULL, 0, 0},
    {"properties", OSSL_PARAM_UTF8_STRING, NULL, 0, 0},
    {NULL, 0, NULL, 0, 0},
};

const OSSL_PARAM gofips_cshake_gettable_ctx_params_tbl[] = {
    {OSSL_DIGEST_PARAM_XOFLEN, OSSL_PARAM_UNSIGNED_INTEGER, NULL, 0, 0},
    {OSSL_DIGEST_PARAM_SIZE, OSSL_PARAM_UNSIGNED_INTEGER, NULL, 0, 0},
    {NULL, 0, NULL, 0, 0},
};

static void *gofips_cshake_128_newctx(void *provctx) { (void)provctx; return gofips_cshake_newctx(128); }
static int gofips_cshake_128_get_params(OSSL_PARAM params[]) { return gofips_cshake_get_params(128, params); }
static void *gofips_cshake_256_newctx(void *provctx) { (void)provctx; return gofips_cshake_newctx(256); }
static int gofips_cshake_256_get_params(OSSL_PARAM params[]) { return gofips_cshake_get_params(256, params); }

const OSSL_DISPATCH gofips_cshake_128_dispatch[] = {
    {OSSL_FUNC_DIGEST_NEWCTX, (OSSL_FUNC)gofips_cshake_128_newctx},
    {OSSL_FUNC_DIGEST_INIT, (OSSL_FUNC)gofips_cshake_init},
    {OSSL_FUNC_DIGEST_UPDATE, (OSSL_FUNC)gofips_cshake_update},
    {OSSL_FUNC_DIGEST_FINAL, (OSSL_FUNC)gofips_cshake_final},
    {OSSL_FUNC_DIGEST_DUPCTX, (OSSL_FUNC)gofips_cshake_dupctx},
    {OSSL_FUNC_DIGEST_FREECTX, (OSSL_FUNC)gofips_cshake_freectx},
    {OSSL_FUNC_DIGEST_GET_PARAMS, (OSSL_FUNC)gofips_cshake_128_get_params},
    {OSSL_FUNC_DIGEST_SET_CTX_PARAMS, (OSSL_FUNC)gofips_cshake_set_ctx_params},
    {OSSL_FUNC_DIGEST_GET_CTX_PARAMS, (OSSL_FUNC)gofips_cshake_get_ctx_params},
    {OSSL_FUNC_DIGEST_SETTABLE_CTX_PARAMS, (OSSL_FUNC)gofips_cshake_settable_ctx_params},
    {OSSL_FUNC_DIGEST_GETTABLE_CTX_PARAMS, (OSSL_FUNC)gofips_cshake_gettable_ctx_params},
    {0, NULL},
};

const OSSL_DISPATCH gofips_cshake_256_dispatch[] = {
    {OSSL_FUNC_DIGEST_NEWCTX, (OSSL_FUNC)gofips_cshake_256_newctx},
    {OSSL_FUNC_DIGEST_INIT, (OSSL_FUNC)gofips_cshake_init},
    {OSSL_FUNC_DIGEST_UPDATE, (OSSL_FUNC)gofips_cshake_update},
    {OSSL_FUNC_DIGEST_FINAL, (OSSL_FUNC)gofips_cshake_final},
    {OSSL_FUNC_DIGEST_DUPCTX, (OSSL_FUNC)gofips_cshake_dupctx},
    {OSSL_FUNC_DIGEST_FREECTX, (OSSL_FUNC)gofips_cshake_freectx},
    {OSSL_FUNC_DIGEST_GET_PARAMS, (OSSL_FUNC)gofips_cshake_256_get_params},
    {OSSL_FUNC_DIGEST_SET_CTX_PARAMS, (OSSL_FUNC)gofips_cshake_set_ctx_params},
    {OSSL_FUNC_DIGEST_GET_CTX_PARAMS, (OSSL_FUNC)gofips_cshake_get_ctx_params},
    {OSSL_FUNC_DIGEST_SETTABLE_CTX_PARAMS, (OSSL_FUNC)gofips_cshake_settable_ctx_params},
    {OSSL_FUNC_DIGEST_GETTABLE_CTX_PARAMS, (OSSL_FUNC)gofips_cshake_gettable_ctx_params},
    {0, NULL},
};

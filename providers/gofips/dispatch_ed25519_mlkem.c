/* dispatch_ed25519_mlkem.c: the tables of ed25519.go and mlkem.go. dispatch.c
 * lists them in its algorithm arrays. */
#include <stddef.h>
#include <stdint.h>
#include <openssl/core.h>
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include "dispatch_abi_compat.h"
#include "dispatch_ed25519_mlkem.h"

/* fork.c */
int gofips_callback_enter(void);
void gofips_callback_leave(int was);

/* Exports key material; the parts that are NULL are left out. Built by hand:
 * the provider links no libcrypto functions. */
int gofips_call_key_cb(OSSL_CALLBACK *cb, void *cbarg, const unsigned char *seed, size_t seedlen,
                       const unsigned char *pub, size_t publen, const unsigned char *priv, size_t privlen) {
    OSSL_PARAM p[4];
    int n = 0, was;
    if (seed != NULL)
        p[n++] = (OSSL_PARAM){OSSL_PKEY_PARAM_ML_KEM_SEED, OSSL_PARAM_OCTET_STRING, (void *)seed, seedlen, 0};
    if (pub != NULL)
        p[n++] = (OSSL_PARAM){OSSL_PKEY_PARAM_PUB_KEY, OSSL_PARAM_OCTET_STRING, (void *)pub, publen, 0};
    if (priv != NULL)
        p[n++] = (OSSL_PARAM){OSSL_PKEY_PARAM_PRIV_KEY, OSSL_PARAM_OCTET_STRING, (void *)priv, privlen, 0};
    p[n] = (OSSL_PARAM){NULL, 0, NULL, 0, 0};
    was = gofips_callback_enter();
    n = cb(p, cbarg);
    gofips_callback_leave(was);
    return n;
}

/* ---- Ed25519 ---- */

extern void *gofips_ed25519_keymgmt_new(void *provctx);
extern void gofips_ed25519_keymgmt_free(void *keydata);
extern int gofips_ed25519_keymgmt_has(const void *keydata, int selection);
extern int gofips_ed25519_keymgmt_import(void *keydata, int selection, const OSSL_PARAM params[]);
extern int gofips_ed25519_keymgmt_export(void *keydata, int selection, OSSL_CALLBACK *cb, void *cbarg);
extern const OSSL_PARAM *gofips_ed25519_keymgmt_key_types(int selection);
extern int gofips_ed25519_keymgmt_get_params(void *keydata, OSSL_PARAM params[]);
extern const OSSL_PARAM *gofips_ed25519_keymgmt_gettable_params(void *provctx);
extern int gofips_ed25519_keymgmt_match(const void *a, const void *b, int selection);
extern int gofips_ed25519_keymgmt_validate(const void *keydata, int selection, int checktype);
extern void *gofips_ed25519_keymgmt_dup(const void *keydata, int selection);
extern void *gofips_ed25519_keymgmt_gen_init(void *provctx, int selection, const OSSL_PARAM params[]);
extern void *gofips_ed25519_keymgmt_gen(void *genctx, OSSL_CALLBACK *cb, void *cbarg);
extern void gofips_ed25519_keymgmt_gen_cleanup(void *genctx);

const OSSL_PARAM gofips_ed25519_key_types[] = {
    {OSSL_PKEY_PARAM_PUB_KEY, OSSL_PARAM_OCTET_STRING, NULL, 0, 0},
    {OSSL_PKEY_PARAM_PRIV_KEY, OSSL_PARAM_OCTET_STRING, NULL, 0, 0},
    {NULL, 0, NULL, 0, 0},
};

const OSSL_PARAM gofips_ed25519_keymgmt_params[] = {
    {OSSL_PKEY_PARAM_BITS, OSSL_PARAM_INTEGER, NULL, 0, 0},
    {OSSL_PKEY_PARAM_SECURITY_BITS, OSSL_PARAM_INTEGER, NULL, 0, 0},
    {OSSL_PKEY_PARAM_MAX_SIZE, OSSL_PARAM_INTEGER, NULL, 0, 0},
    {OSSL_PKEY_PARAM_MANDATORY_DIGEST, OSSL_PARAM_UTF8_STRING, NULL, 0, 0},
    {OSSL_PKEY_PARAM_PUB_KEY, OSSL_PARAM_OCTET_STRING, NULL, 0, 0},
    {OSSL_PKEY_PARAM_PRIV_KEY, OSSL_PARAM_OCTET_STRING, NULL, 0, 0},
    {NULL, 0, NULL, 0, 0},
};

const OSSL_DISPATCH gofips_ed25519_keymgmt_dispatch[] = {
    {OSSL_FUNC_KEYMGMT_NEW, (OSSL_FUNC)gofips_ed25519_keymgmt_new},
    {OSSL_FUNC_KEYMGMT_FREE, (OSSL_FUNC)gofips_ed25519_keymgmt_free},
    {OSSL_FUNC_KEYMGMT_HAS, (OSSL_FUNC)gofips_ed25519_keymgmt_has},
    {OSSL_FUNC_KEYMGMT_IMPORT, (OSSL_FUNC)gofips_ed25519_keymgmt_import},
    {OSSL_FUNC_KEYMGMT_IMPORT_TYPES, (OSSL_FUNC)gofips_ed25519_keymgmt_key_types},
    {OSSL_FUNC_KEYMGMT_EXPORT, (OSSL_FUNC)gofips_ed25519_keymgmt_export},
    {OSSL_FUNC_KEYMGMT_EXPORT_TYPES, (OSSL_FUNC)gofips_ed25519_keymgmt_key_types},
    {OSSL_FUNC_KEYMGMT_GET_PARAMS, (OSSL_FUNC)gofips_ed25519_keymgmt_get_params},
    {OSSL_FUNC_KEYMGMT_GETTABLE_PARAMS, (OSSL_FUNC)gofips_ed25519_keymgmt_gettable_params},
    {OSSL_FUNC_KEYMGMT_MATCH, (OSSL_FUNC)gofips_ed25519_keymgmt_match},
    {OSSL_FUNC_KEYMGMT_VALIDATE, (OSSL_FUNC)gofips_ed25519_keymgmt_validate},
    {OSSL_FUNC_KEYMGMT_DUP, (OSSL_FUNC)gofips_ed25519_keymgmt_dup},
    {OSSL_FUNC_KEYMGMT_GEN_INIT, (OSSL_FUNC)gofips_ed25519_keymgmt_gen_init},
    {OSSL_FUNC_KEYMGMT_GEN, (OSSL_FUNC)gofips_ed25519_keymgmt_gen},
    {OSSL_FUNC_KEYMGMT_GEN_CLEANUP, (OSSL_FUNC)gofips_ed25519_keymgmt_gen_cleanup},
    {0, NULL},
};

extern void *gofips_ed25519_sig_newctx(void *provctx, const char *propq);
extern void gofips_ed25519_sig_freectx(void *sctx);
extern void *gofips_ed25519_sig_dupctx(void *sctx);
extern int gofips_ed25519_sig_digest_init(void *sctx, const char *mdname, void *provkey, const OSSL_PARAM params[]);
extern int gofips_ed25519_sig_prehash_init(void *sctx, void *provkey, const OSSL_PARAM params[]);
extern int gofips_ed25519_sig_message_init(void *sctx, void *provkey, const OSSL_PARAM params[]);
extern int gofips_ed25519_sig_ph_prehash_init(void *sctx, void *provkey, const OSSL_PARAM params[]);
extern int gofips_ed25519_sig_ph_message_init(void *sctx, void *provkey, const OSSL_PARAM params[]);
extern int gofips_ed25519_sig_sign(void *sctx, unsigned char *sig, size_t *siglen, size_t sigsize, const unsigned char *tbs, size_t tbslen);
extern int gofips_ed25519_sig_verify(void *sctx, const unsigned char *sig, size_t siglen, const unsigned char *tbs, size_t tbslen);
extern int gofips_ed25519_sig_set_ctx_params(void *sctx, const OSSL_PARAM params[]);
extern int gofips_ed25519_sig_get_ctx_params(void *sctx, OSSL_PARAM params[]);
extern const OSSL_PARAM *gofips_ed25519_sig_settable_ctx_params(void *sctx, void *provctx);
extern const OSSL_PARAM *gofips_ed25519_sig_gettable_ctx_params(void *sctx, void *provctx);

const OSSL_PARAM gofips_ed25519_sig_settable_tbl[] = {
    {OSSL_SIGNATURE_PARAM_INSTANCE, OSSL_PARAM_UTF8_STRING, NULL, 0, 0},
    {OSSL_SIGNATURE_PARAM_CONTEXT_STRING, OSSL_PARAM_OCTET_STRING, NULL, 0, 0},
    {NULL, 0, NULL, 0, 0},
};

const OSSL_PARAM gofips_ed25519_sig_gettable_tbl[] = {
    {OSSL_SIGNATURE_PARAM_ALGORITHM_ID, OSSL_PARAM_OCTET_STRING, NULL, 0, 0},
    {NULL, 0, NULL, 0, 0},
};

static const char **ed25519_key_types(void) {
    static const char *types[] = {"ED25519", NULL};
    return types;
}

/* OpenSSL before 3.4 skips the ids it does not know (query-key-types and the
 * message inits). */
#define ED25519_SIG_COMMON \
    {OSSL_FUNC_SIGNATURE_NEWCTX, (OSSL_FUNC)gofips_ed25519_sig_newctx}, \
    {OSSL_FUNC_SIGNATURE_FREECTX, (OSSL_FUNC)gofips_ed25519_sig_freectx}, \
    {OSSL_FUNC_SIGNATURE_DUPCTX, (OSSL_FUNC)gofips_ed25519_sig_dupctx}, \
    {OSSL_FUNC_SIGNATURE_SIGN, (OSSL_FUNC)gofips_ed25519_sig_sign}, \
    {OSSL_FUNC_SIGNATURE_VERIFY, (OSSL_FUNC)gofips_ed25519_sig_verify}, \
    {OSSL_FUNC_SIGNATURE_QUERY_KEY_TYPES, (OSSL_FUNC)ed25519_key_types}, \
    {OSSL_FUNC_SIGNATURE_SET_CTX_PARAMS, (OSSL_FUNC)gofips_ed25519_sig_set_ctx_params}, \
    {OSSL_FUNC_SIGNATURE_SETTABLE_CTX_PARAMS, (OSSL_FUNC)gofips_ed25519_sig_settable_ctx_params}, \
    {OSSL_FUNC_SIGNATURE_GET_CTX_PARAMS, (OSSL_FUNC)gofips_ed25519_sig_get_ctx_params}, \
    {OSSL_FUNC_SIGNATURE_GETTABLE_CTX_PARAMS, (OSSL_FUNC)gofips_ed25519_sig_gettable_ctx_params}

const OSSL_DISPATCH gofips_ed25519_sig_dispatch[] = {
    ED25519_SIG_COMMON,
    {OSSL_FUNC_SIGNATURE_SIGN_INIT, (OSSL_FUNC)gofips_ed25519_sig_prehash_init},
    {OSSL_FUNC_SIGNATURE_VERIFY_INIT, (OSSL_FUNC)gofips_ed25519_sig_prehash_init},
    {OSSL_FUNC_SIGNATURE_SIGN_MESSAGE_INIT, (OSSL_FUNC)gofips_ed25519_sig_message_init},
    {OSSL_FUNC_SIGNATURE_VERIFY_MESSAGE_INIT, (OSSL_FUNC)gofips_ed25519_sig_message_init},
    {OSSL_FUNC_SIGNATURE_DIGEST_SIGN_INIT, (OSSL_FUNC)gofips_ed25519_sig_digest_init},
    {OSSL_FUNC_SIGNATURE_DIGEST_SIGN, (OSSL_FUNC)gofips_ed25519_sig_sign},
    {OSSL_FUNC_SIGNATURE_DIGEST_VERIFY_INIT, (OSSL_FUNC)gofips_ed25519_sig_digest_init},
    {OSSL_FUNC_SIGNATURE_DIGEST_VERIFY, (OSSL_FUNC)gofips_ed25519_sig_verify},
    {0, NULL},
};

const OSSL_DISPATCH gofips_ed25519ph_sig_dispatch[] = {
    ED25519_SIG_COMMON,
    {OSSL_FUNC_SIGNATURE_SIGN_INIT, (OSSL_FUNC)gofips_ed25519_sig_ph_prehash_init},
    {OSSL_FUNC_SIGNATURE_VERIFY_INIT, (OSSL_FUNC)gofips_ed25519_sig_ph_prehash_init},
    {OSSL_FUNC_SIGNATURE_SIGN_MESSAGE_INIT, (OSSL_FUNC)gofips_ed25519_sig_ph_message_init},
    {OSSL_FUNC_SIGNATURE_VERIFY_MESSAGE_INIT, (OSSL_FUNC)gofips_ed25519_sig_ph_message_init},
    {0, NULL},
};

/* ---- ML-KEM and the EC hybrid ---- */

extern uint64_t gofips_mlkem_keymgmt_new(int variant);
extern void gofips_mlkem_keymgmt_free(void *keydata);
extern int gofips_mlkem_keymgmt_has(const void *keydata, int selection);
extern int gofips_mlkem_keymgmt_import(void *keydata, int selection, const OSSL_PARAM params[]);
extern int gofips_mlkem_keymgmt_export(void *keydata, int selection, OSSL_CALLBACK *cb, void *cbarg);
extern const OSSL_PARAM *gofips_mlkem_keymgmt_key_types(int selection);
extern int gofips_mlkem_keymgmt_get_params(void *keydata, OSSL_PARAM params[]);
extern const OSSL_PARAM *gofips_mlkem_keymgmt_gettable_params(void *provctx);
extern int gofips_mlkem_keymgmt_set_params(void *keydata, const OSSL_PARAM params[]);
extern const OSSL_PARAM *gofips_mlkem_keymgmt_settable_params(void *provctx);
extern int gofips_mlkem_keymgmt_match(const void *a, const void *b, int selection);
extern int gofips_mlkem_keymgmt_validate(const void *keydata, int selection, int checktype);
extern void *gofips_mlkem_keymgmt_dup(const void *keydata, int selection);
extern uint64_t gofips_mlkem_keymgmt_gen_init(int variant, int selection, const OSSL_PARAM params[]);
extern int gofips_mlkem_keymgmt_gen_set_params(void *genctx, const OSSL_PARAM params[]);
extern const OSSL_PARAM *gofips_mlkem_keymgmt_gen_settable_params(void *genctx, void *provctx);
extern void *gofips_mlkem_keymgmt_gen(void *genctx, OSSL_CALLBACK *cb, void *cbarg);
extern void gofips_mlkem_keymgmt_gen_cleanup(void *genctx);

const OSSL_PARAM gofips_mlkem_key_types[] = {
    {OSSL_PKEY_PARAM_ML_KEM_SEED, OSSL_PARAM_OCTET_STRING, NULL, 0, 0},
    {OSSL_PKEY_PARAM_PRIV_KEY, OSSL_PARAM_OCTET_STRING, NULL, 0, 0},
    {OSSL_PKEY_PARAM_PUB_KEY, OSSL_PARAM_OCTET_STRING, NULL, 0, 0},
    {NULL, 0, NULL, 0, 0},
};

const OSSL_PARAM gofips_mlkem_keymgmt_params[] = {
    {OSSL_PKEY_PARAM_BITS, OSSL_PARAM_INTEGER, NULL, 0, 0},
    {OSSL_PKEY_PARAM_SECURITY_BITS, OSSL_PARAM_INTEGER, NULL, 0, 0},
    {OSSL_PKEY_PARAM_MAX_SIZE, OSSL_PARAM_INTEGER, NULL, 0, 0},
    {OSSL_PKEY_PARAM_ML_KEM_SEED, OSSL_PARAM_OCTET_STRING, NULL, 0, 0},
    {OSSL_PKEY_PARAM_PUB_KEY, OSSL_PARAM_OCTET_STRING, NULL, 0, 0},
    {OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, OSSL_PARAM_OCTET_STRING, NULL, 0, 0},
    {NULL, 0, NULL, 0, 0},
};

const OSSL_PARAM gofips_mlkem_settable_params_tbl[] = {
    {OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, OSSL_PARAM_OCTET_STRING, NULL, 0, 0},
    {NULL, 0, NULL, 0, 0},
};

const OSSL_PARAM gofips_mlkem_gen_settable_tbl[] = {
    {OSSL_PKEY_PARAM_GROUP_NAME, OSSL_PARAM_UTF8_STRING, NULL, 0, 0},
    {OSSL_PKEY_PARAM_ML_KEM_SEED, OSSL_PARAM_OCTET_STRING, NULL, 0, 0},
    {NULL, 0, NULL, 0, 0},
};

const OSSL_PARAM gofips_mlkem_no_params[] = {{NULL, 0, NULL, 0, 0}};

/* v indexes kemAlgs in mlkem.go */
#define MLKEM_KEYMGMT(name, v) \
static void *name##_new(void *provctx) { \
    (void)provctx; \
    return (void *)(uintptr_t)gofips_mlkem_keymgmt_new(v); \
} \
static void *name##_gen_init(void *provctx, int selection, const OSSL_PARAM params[]) { \
    (void)provctx; \
    return (void *)(uintptr_t)gofips_mlkem_keymgmt_gen_init(v, selection, params); \
} \
const OSSL_DISPATCH name##_keymgmt_dispatch[] = { \
    {OSSL_FUNC_KEYMGMT_NEW, (OSSL_FUNC)name##_new}, \
    {OSSL_FUNC_KEYMGMT_FREE, (OSSL_FUNC)gofips_mlkem_keymgmt_free}, \
    {OSSL_FUNC_KEYMGMT_HAS, (OSSL_FUNC)gofips_mlkem_keymgmt_has}, \
    {OSSL_FUNC_KEYMGMT_IMPORT, (OSSL_FUNC)gofips_mlkem_keymgmt_import}, \
    {OSSL_FUNC_KEYMGMT_IMPORT_TYPES, (OSSL_FUNC)gofips_mlkem_keymgmt_key_types}, \
    {OSSL_FUNC_KEYMGMT_EXPORT, (OSSL_FUNC)gofips_mlkem_keymgmt_export}, \
    {OSSL_FUNC_KEYMGMT_EXPORT_TYPES, (OSSL_FUNC)gofips_mlkem_keymgmt_key_types}, \
    {OSSL_FUNC_KEYMGMT_GET_PARAMS, (OSSL_FUNC)gofips_mlkem_keymgmt_get_params}, \
    {OSSL_FUNC_KEYMGMT_GETTABLE_PARAMS, (OSSL_FUNC)gofips_mlkem_keymgmt_gettable_params}, \
    {OSSL_FUNC_KEYMGMT_SET_PARAMS, (OSSL_FUNC)gofips_mlkem_keymgmt_set_params}, \
    {OSSL_FUNC_KEYMGMT_SETTABLE_PARAMS, (OSSL_FUNC)gofips_mlkem_keymgmt_settable_params}, \
    {OSSL_FUNC_KEYMGMT_MATCH, (OSSL_FUNC)gofips_mlkem_keymgmt_match}, \
    {OSSL_FUNC_KEYMGMT_VALIDATE, (OSSL_FUNC)gofips_mlkem_keymgmt_validate}, \
    {OSSL_FUNC_KEYMGMT_DUP, (OSSL_FUNC)gofips_mlkem_keymgmt_dup}, \
    {OSSL_FUNC_KEYMGMT_GEN_INIT, (OSSL_FUNC)name##_gen_init}, \
    {OSSL_FUNC_KEYMGMT_GEN_SET_PARAMS, (OSSL_FUNC)gofips_mlkem_keymgmt_gen_set_params}, \
    {OSSL_FUNC_KEYMGMT_GEN_SETTABLE_PARAMS, (OSSL_FUNC)gofips_mlkem_keymgmt_gen_settable_params}, \
    {OSSL_FUNC_KEYMGMT_GEN, (OSSL_FUNC)gofips_mlkem_keymgmt_gen}, \
    {OSSL_FUNC_KEYMGMT_GEN_CLEANUP, (OSSL_FUNC)gofips_mlkem_keymgmt_gen_cleanup}, \
    {0, NULL}, \
};

MLKEM_KEYMGMT(gofips_mlkem768, 0)
MLKEM_KEYMGMT(gofips_mlkem1024, 1)
MLKEM_KEYMGMT(gofips_p384mlkem1024, 2)

extern void *gofips_mlkem_kem_newctx(void *provctx);
extern void gofips_mlkem_kem_freectx(void *kctx);
extern void *gofips_mlkem_kem_dupctx(void *kctx);
extern int gofips_mlkem_kem_encapsulate_init(void *kctx, void *provkey, const OSSL_PARAM params[]);
extern int gofips_mlkem_kem_encapsulate(void *kctx, unsigned char *ct, size_t *ctlen, unsigned char *secret, size_t *secretlen);
extern int gofips_mlkem_kem_decapsulate_init(void *kctx, void *provkey, const OSSL_PARAM params[]);
extern int gofips_mlkem_kem_decapsulate(void *kctx, unsigned char *secret, size_t *secretlen, const unsigned char *ct, size_t ctlen);
extern int gofips_mlkem_kem_set_ctx_params(void *kctx, const OSSL_PARAM params[]);
extern const OSSL_PARAM *gofips_mlkem_kem_settable_ctx_params(void *kctx, void *provctx);

static const OSSL_DISPATCH mlkem_kem_dispatch[] = {
    {OSSL_FUNC_KEM_NEWCTX, (OSSL_FUNC)gofips_mlkem_kem_newctx},
    {OSSL_FUNC_KEM_FREECTX, (OSSL_FUNC)gofips_mlkem_kem_freectx},
    {OSSL_FUNC_KEM_DUPCTX, (OSSL_FUNC)gofips_mlkem_kem_dupctx},
    {OSSL_FUNC_KEM_ENCAPSULATE_INIT, (OSSL_FUNC)gofips_mlkem_kem_encapsulate_init},
    {OSSL_FUNC_KEM_ENCAPSULATE, (OSSL_FUNC)gofips_mlkem_kem_encapsulate},
    {OSSL_FUNC_KEM_DECAPSULATE_INIT, (OSSL_FUNC)gofips_mlkem_kem_decapsulate_init},
    {OSSL_FUNC_KEM_DECAPSULATE, (OSSL_FUNC)gofips_mlkem_kem_decapsulate},
    {OSSL_FUNC_KEM_SET_CTX_PARAMS, (OSSL_FUNC)gofips_mlkem_kem_set_ctx_params},
    {OSSL_FUNC_KEM_SETTABLE_CTX_PARAMS, (OSSL_FUNC)gofips_mlkem_kem_settable_ctx_params},
    {0, NULL},
};

const OSSL_ALGORITHM gofips_kem_algorithms[] = {
    {GOFIPS_NAMES_ML_KEM_768, "provider=gofips,fips=yes", mlkem_kem_dispatch,
     "ML-KEM-768 (Go Cryptographic Module v1.0.0, CMVP #5247)"},
    {GOFIPS_NAMES_ML_KEM_1024, "provider=gofips,fips=yes", mlkem_kem_dispatch,
     "ML-KEM-1024 (Go Cryptographic Module v1.0.0, CMVP #5247)"},
    {"SecP384r1MLKEM1024", "provider=gofips,fips=yes", mlkem_kem_dispatch,
     "ECDH P-384 and ML-KEM-1024, for TLS 1.3 (Go Cryptographic Module v1.0.0, CMVP #5247)"},
    {NULL, NULL, NULL, NULL},
};

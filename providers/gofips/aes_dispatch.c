/* Dispatch tables and C-side contexts for the AES ciphers: GCM (tls.go), CBC
 * and CTR (aesmodes.go). dispatch.c lists the tables.
 *
 * Each call from C into Go takes a process-wide lock in the Go runtime, so
 * the calls that need no cryptography are answered here. Everything else,
 * including every check on keys, nonces and tags, is in Go. */
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include "cipher_state.h"
#include "dispatch_abi_compat.h"

static int no_params(const OSSL_PARAM *p) { return p == NULL || p->key == NULL; }

/* A size that EVP asks for while it sets up an operation. Returns 0 for any
 * other kind of query, which then goes to Go. */
static int put_size(OSSL_PARAM *p, size_t v) {
    if (p->data_type != OSSL_PARAM_UNSIGNED_INTEGER || p->data == NULL) return 0;
    if (p->data_size == sizeof(uint32_t)) {
        uint32_t u = (uint32_t)v;
        memcpy(p->data, &u, sizeof u);
    } else if (p->data_size == sizeof(uint64_t)) {
        uint64_t u = v;
        memcpy(p->data, &u, sizeof u);
    } else {
        return 0;
    }
    p->return_size = p->data_size;
    return 1;
}

/* ---- AES-GCM ---- */

#define GCM_IVLEN 12

extern void gofips_gcm_free(uint64_t handle);
extern uint64_t gofips_gcm_dup(uint64_t handle);
extern int gofips_gcm_init(gofips_gcm_state *st, const unsigned char *key, size_t keylen, const unsigned char *iv, size_t ivlen, const OSSL_PARAM params[], int enc);
extern int gofips_gcm_update(gofips_gcm_state *st, unsigned char *out, size_t *outl, size_t outsize, const unsigned char *in, size_t inl);
extern int gofips_gcm_final(gofips_gcm_state *st, unsigned char *out, size_t *outl, size_t outsize);
extern int gofips_gcm_cipher(gofips_gcm_state *st, unsigned char *out, size_t *outl, size_t outsize, const unsigned char *in, size_t inl);
extern int gofips_gcm_get_params(int keylen, OSSL_PARAM params[]);
extern int gofips_gcm_get_ctx_params(gofips_gcm_state *st, OSSL_PARAM params[]);
extern int gofips_gcm_set_ctx_params(gofips_gcm_state *st, const OSSL_PARAM params[]);

static void *gcm_newctx(int keylen) {
    gofips_gcm_state *st = calloc(1, sizeof *st);
    if (st == NULL) return NULL;
    st->keylen = keylen;
    st->taglen = sizeof st->tag;
    return st;
}

static void gofips_cipher_freectx(void *cctx) {
    gofips_gcm_state *st = cctx;
    if (st == NULL) return;
    if (st->handle != 0) gofips_gcm_free(st->handle);
    free(st);
}

static void *gofips_cipher_dupctx(void *cctx) {
    gofips_gcm_state *st = cctx, *n;
    if (st == NULL || (n = malloc(sizeof *n)) == NULL) return NULL;
    *n = *st;
    if (st->handle != 0 && (n->handle = gofips_gcm_dup(st->handle)) == 0) {
        free(n);
        return NULL;
    }
    return n;
}

/* Go may change the message state: what it published no longer holds. */
static gofips_gcm_state *gcm_enter(gofips_gcm_state *st) {
    st->done = st->has_tag = 0;
    return st;
}

static int gcm_init(gofips_gcm_state *st, const unsigned char *key, size_t keylen, const unsigned char *iv, size_t ivlen, const OSSL_PARAM params[], int enc) {
    if (st == NULL) return 0;
    /* EVP's first init often sets nothing: there is no state yet to reset. */
    if (st->handle == 0 && key == NULL && iv == NULL && no_params(params)) return 1;
    return gofips_gcm_init(gcm_enter(st), key, keylen, iv, ivlen, params, enc);
}

static int gofips_cipher_encrypt_init(void *cctx, const unsigned char *key, size_t keylen, const unsigned char *iv, size_t ivlen, const OSSL_PARAM params[]) {
    return gcm_init(cctx, key, keylen, iv, ivlen, params, 1);
}

static int gofips_cipher_decrypt_init(void *cctx, const unsigned char *key, size_t keylen, const unsigned char *iv, size_t ivlen, const OSSL_PARAM params[]) {
    return gcm_init(cctx, key, keylen, iv, ivlen, params, 0);
}

static int gofips_cipher_update(void *cctx, unsigned char *out, size_t *outl, size_t outsize, const unsigned char *in, size_t inl) {
    return cctx == NULL ? 0 : gofips_gcm_update(cctx, out, outl, outsize, in, inl);
}

static int gofips_cipher_final(void *cctx, unsigned char *out, size_t *outl, size_t outsize) {
    gofips_gcm_state *st = cctx;
    if (st == NULL || outl == NULL) return 0;
    if (st->done) {
        *outl = 0;
        return 1;
    }
    return gofips_gcm_final(st, out, outl, outsize);
}

static int gofips_cipher_cipher(void *cctx, unsigned char *out, size_t *outl, size_t outsize, const unsigned char *in, size_t inl) {
    gofips_gcm_state *st = cctx;
    if (st == NULL) return 0;
    if (in == NULL && st->done) return gofips_cipher_final(st, out, outl, outsize);
    return gofips_gcm_cipher(st, out, outl, outsize, in, inl);
}

static int gofips_cipher_get_ctx_params(void *cctx, OSSL_PARAM params[]) {
    gofips_gcm_state *st = cctx;
    OSSL_PARAM *p;
    if (st == NULL || params == NULL) return 0;
    for (p = params; p->key != NULL; p++) {
        if (strcmp(p->key, OSSL_CIPHER_PARAM_KEYLEN) == 0) {
            if (!put_size(p, st->keylen)) break;
        } else if (strcmp(p->key, OSSL_CIPHER_PARAM_IVLEN) == 0) {
            if (!put_size(p, GCM_IVLEN)) break;
        } else if (strcmp(p->key, OSSL_CIPHER_PARAM_AEAD_TAGLEN) == 0) {
            if (!put_size(p, st->taglen)) break;
        } else if (strcmp(p->key, OSSL_CIPHER_PARAM_AEAD_TAG) == 0 && st->has_tag
                   && p->data != NULL && p->data_size >= 12 && p->data_size <= sizeof st->tag) {
            memcpy(p->data, st->tag, p->data_size);
            p->return_size = p->data_size;
        } else {
            break;
        }
    }
    return p->key == NULL ? 1 : gofips_gcm_get_ctx_params(st, params);
}

static int gofips_cipher_set_ctx_params(void *cctx, const OSSL_PARAM params[]) {
    gofips_gcm_state *st = cctx;
    if (st == NULL || params == NULL) return 0;
    /* EVP_CTRL_AEAD_SET_IVLEN with the only length there is. */
    if (params->key != NULL && strcmp(params->key, OSSL_CIPHER_PARAM_IVLEN) == 0
        && params->data_type == OSSL_PARAM_UNSIGNED_INTEGER && params->data != NULL
        && params->data_size == sizeof(size_t) && *(const size_t *)params->data == GCM_IVLEN
        && params[1].key == NULL)
        return 1;
    st->done = 0;
    return gofips_gcm_set_ctx_params(st, params);
}

#define GCM(name, bits) \
    static void *gofips_##name##_newctx(void *provctx) { (void)provctx; return gcm_newctx(bits / 8); } \
    static int gofips_##name##_get_params(OSSL_PARAM params[]) { return gofips_gcm_get_params(bits / 8, params); } \
    const OSSL_DISPATCH gofips_##name##_dispatch[] = { \
        {OSSL_FUNC_CIPHER_NEWCTX, (OSSL_FUNC)gofips_##name##_newctx}, \
        {OSSL_FUNC_CIPHER_FREECTX, (OSSL_FUNC)gofips_cipher_freectx}, \
        {OSSL_FUNC_CIPHER_DUPCTX, (OSSL_FUNC)gofips_cipher_dupctx}, \
        {OSSL_FUNC_CIPHER_ENCRYPT_INIT, (OSSL_FUNC)gofips_cipher_encrypt_init}, \
        {OSSL_FUNC_CIPHER_DECRYPT_INIT, (OSSL_FUNC)gofips_cipher_decrypt_init}, \
        {OSSL_FUNC_CIPHER_UPDATE, (OSSL_FUNC)gofips_cipher_update}, \
        {OSSL_FUNC_CIPHER_FINAL, (OSSL_FUNC)gofips_cipher_final}, \
        {OSSL_FUNC_CIPHER_CIPHER, (OSSL_FUNC)gofips_cipher_cipher}, \
        {OSSL_FUNC_CIPHER_GET_PARAMS, (OSSL_FUNC)gofips_##name##_get_params}, \
        {OSSL_FUNC_CIPHER_GET_CTX_PARAMS, (OSSL_FUNC)gofips_cipher_get_ctx_params}, \
        {OSSL_FUNC_CIPHER_SET_CTX_PARAMS, (OSSL_FUNC)gofips_cipher_set_ctx_params}, \
        {0, NULL}, \
    }

GCM(gcm128, 128);
GCM(gcm192, 192);
GCM(gcm256, 256);

/* ---- AES-CBC and AES-CTR ---- */

#define AESMODE_IVLEN 16

extern void gofips_aesmode_free(uint64_t handle);
extern uint64_t gofips_aesmode_dup(uint64_t handle);
extern int gofips_aesmode_init(gofips_aesmode_state *st, const unsigned char *key, size_t keylen, const unsigned char *iv, size_t ivlen, const OSSL_PARAM params[], int enc);
extern int gofips_aesmode_do_update(gofips_aesmode_state *st, unsigned char *out, size_t *outl, size_t outsize, const unsigned char *in, size_t inl);
extern int gofips_aesmode_do_final(gofips_aesmode_state *st, unsigned char *out, size_t *outl, size_t outsize);
extern int gofips_aesmode_do_cipher(gofips_aesmode_state *st, unsigned char *out, size_t *outl, size_t outsize, const unsigned char *in, size_t inl);
extern int gofips_aesmode_get_params(int ctr, int keylen, OSSL_PARAM params[]);
extern int gofips_aesmode_do_get_ctx_params(gofips_aesmode_state *st, OSSL_PARAM params[]);
extern int gofips_aesmode_do_set_ctx_params(gofips_aesmode_state *st, const OSSL_PARAM params[]);

static void *aesmode_newctx(int ctr, int keylen) {
    gofips_aesmode_state *st = calloc(1, sizeof *st);
    if (st == NULL) return NULL;
    st->ctr = ctr;
    st->keylen = keylen;
    return st;
}

static void gofips_aesmode_freectx(void *cctx) {
    gofips_aesmode_state *st = cctx;
    if (st == NULL) return;
    if (st->handle != 0) gofips_aesmode_free(st->handle);
    free(st);
}

static void *gofips_aesmode_dupctx(void *cctx) {
    gofips_aesmode_state *st = cctx, *n;
    if (st == NULL || (n = malloc(sizeof *n)) == NULL) return NULL;
    *n = *st;
    if (st->handle != 0 && (n->handle = gofips_aesmode_dup(st->handle)) == 0) {
        free(n);
        return NULL;
    }
    return n;
}

static int aesmode_init(gofips_aesmode_state *st, const unsigned char *key, size_t keylen, const unsigned char *iv, size_t ivlen, const OSSL_PARAM params[], int enc) {
    if (st == NULL) return 0;
    if (st->handle == 0 && key == NULL && iv == NULL && no_params(params)) return 1;
    return gofips_aesmode_init(st, key, keylen, iv, ivlen, params, enc);
}

static int gofips_aesmode_encrypt_init(void *cctx, const unsigned char *key, size_t keylen, const unsigned char *iv, size_t ivlen, const OSSL_PARAM params[]) {
    return aesmode_init(cctx, key, keylen, iv, ivlen, params, 1);
}

static int gofips_aesmode_decrypt_init(void *cctx, const unsigned char *key, size_t keylen, const unsigned char *iv, size_t ivlen, const OSSL_PARAM params[]) {
    return aesmode_init(cctx, key, keylen, iv, ivlen, params, 0);
}

static int gofips_aesmode_update(void *cctx, unsigned char *out, size_t *outl, size_t outsize, const unsigned char *in, size_t inl) {
    return cctx == NULL ? 0 : gofips_aesmode_do_update(cctx, out, outl, outsize, in, inl);
}

static int gofips_aesmode_final(void *cctx, unsigned char *out, size_t *outl, size_t outsize) {
    gofips_aesmode_state *st = cctx;
    if (st == NULL || outl == NULL) return 0;
    if (st->ctr) { /* a stream cipher holds nothing back */
        *outl = 0;
        return st->ready;
    }
    return gofips_aesmode_do_final(st, out, outl, outsize);
}

static int gofips_aesmode_cipher(void *cctx, unsigned char *out, size_t *outl, size_t outsize, const unsigned char *in, size_t inl) {
    return cctx == NULL ? 0 : gofips_aesmode_do_cipher(cctx, out, outl, outsize, in, inl);
}

static int gofips_aesmode_get_ctx_params(void *cctx, OSSL_PARAM params[]) {
    gofips_aesmode_state *st = cctx;
    OSSL_PARAM *p;
    if (st == NULL || params == NULL) return 0;
    for (p = params; p->key != NULL; p++) {
        if (strcmp(p->key, OSSL_CIPHER_PARAM_KEYLEN) == 0) {
            if (!put_size(p, st->keylen)) break;
        } else if (strcmp(p->key, OSSL_CIPHER_PARAM_IVLEN) == 0) {
            if (!put_size(p, AESMODE_IVLEN)) break;
        } else {
            break;
        }
    }
    return p->key == NULL ? 1 : gofips_aesmode_do_get_ctx_params(st, params);
}

static int gofips_aesmode_set_ctx_params(void *cctx, const OSSL_PARAM params[]) {
    return cctx == NULL ? 0 : gofips_aesmode_do_set_ctx_params(cctx, params);
}

#define P_UINT(key) {key, OSSL_PARAM_UNSIGNED_INTEGER, NULL, 0, OSSL_PARAM_UNMODIFIED}
#define P_OCTETS(key) {key, OSSL_PARAM_OCTET_STRING, NULL, 0, OSSL_PARAM_UNMODIFIED}
#define P_END {NULL, 0, NULL, 0, 0}

static const OSSL_PARAM gofips_aesmode_gettable_params_tbl[] = {
    P_UINT(OSSL_CIPHER_PARAM_MODE), P_UINT(OSSL_CIPHER_PARAM_KEYLEN),
    P_UINT(OSSL_CIPHER_PARAM_IVLEN), P_UINT(OSSL_CIPHER_PARAM_BLOCK_SIZE), P_END};
static const OSSL_PARAM gofips_aesmode_gettable_ctx_params_tbl[] = {
    P_UINT(OSSL_CIPHER_PARAM_KEYLEN), P_UINT(OSSL_CIPHER_PARAM_IVLEN),
    P_UINT(OSSL_CIPHER_PARAM_PADDING), P_UINT(OSSL_CIPHER_PARAM_NUM),
    P_OCTETS(OSSL_CIPHER_PARAM_IV), P_OCTETS(OSSL_CIPHER_PARAM_UPDATED_IV), P_END};
static const OSSL_PARAM gofips_aesmode_settable_ctx_params_tbl[] = {
    P_UINT(OSSL_CIPHER_PARAM_PADDING), P_UINT(OSSL_CIPHER_PARAM_KEYLEN),
    P_UINT(OSSL_CIPHER_PARAM_NUM), P_END};

static const OSSL_PARAM *gofips_aesmode_gettable_params(void *provctx) { (void)provctx; return gofips_aesmode_gettable_params_tbl; }
static const OSSL_PARAM *gofips_aesmode_gettable_ctx_params(void *cctx, void *provctx) { (void)cctx; (void)provctx; return gofips_aesmode_gettable_ctx_params_tbl; }
static const OSSL_PARAM *gofips_aesmode_settable_ctx_params(void *cctx, void *provctx) { (void)cctx; (void)provctx; return gofips_aesmode_settable_ctx_params_tbl; }

#define AESMODE(name, ctr, bits) \
    static void *name##_newctx(void *provctx) { (void)provctx; return aesmode_newctx(ctr, bits / 8); } \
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

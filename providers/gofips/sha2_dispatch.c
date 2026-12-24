/* SHA-2 digest contexts and dispatch tables. The hashing is in sha2.go; this
 * file keeps the context and collects short input, so that a short message
 * needs one call into Go. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include "dispatch_abi_compat.h"

extern int gofips_sha2_write(uint64_t *handle, int variant, const unsigned char *buf, size_t n, const unsigned char *in, size_t inl);
extern int gofips_sha2_final(uint64_t handle, int variant, const unsigned char *buf, size_t n, unsigned char *out);
extern uint64_t gofips_sha2_dup(uint64_t src, int variant);
extern void gofips_sha2_free(uint64_t handle);

#define MAX_DIGEST 64

typedef struct {
    uint64_t handle; /* Go hash state; 0 while everything fits in buf */
    int variant;
    size_t size;
    enum { HASHING, FINISHED, FAILED } state;
    size_t n;               /* bytes in use in buf */
    unsigned char buf[512]; /* input not yet hashed; the digest once FINISHED */
} sha2_ctx;

static void *sha2_newctx(int variant, size_t size) {
    sha2_ctx *c = malloc(sizeof *c);
    if (c == NULL) return NULL;
    c->handle = 0;
    c->variant = variant;
    c->size = size;
    c->state = HASHING;
    c->n = 0;
    return c;
}

static void sha2_reset(sha2_ctx *c) {
    if (c->handle != 0) gofips_sha2_free(c->handle);
    explicit_bzero(c->buf, c->n);
    c->handle = 0;
    c->state = HASHING;
    c->n = 0;
}

static int gofips_sha2_ctx_init(void *dctx, const OSSL_PARAM params[]) {
    (void)params;
    if (dctx == NULL) return 0;
    sha2_reset(dctx);
    return 1;
}

static int gofips_sha2_ctx_update(void *dctx, const unsigned char *in, size_t inl) {
    sha2_ctx *c = dctx;
    if (c == NULL || c->state != HASHING || (in == NULL && inl > 0)) return 0;
    if (inl == 0) return 1;
    if (inl <= sizeof c->buf - c->n) {
        memcpy(c->buf + c->n, in, inl);
        c->n += inl;
        return 1;
    }
    if (gofips_sha2_write(&c->handle, c->variant, c->buf, c->n, in, inl) != 1) {
        c->state = FAILED;
        return 0;
    }
    explicit_bzero(c->buf, c->n);
    c->n = 0;
    return 1;
}

static int gofips_sha2_ctx_final(void *dctx, unsigned char *out, size_t *outl, size_t outsz) {
    sha2_ctx *c = dctx;
    unsigned char md[MAX_DIGEST];
    if (c == NULL || out == NULL || outl == NULL || outsz < c->size || c->state == FAILED) return 0;
    if (c->state == HASHING) {
        if (gofips_sha2_final(c->handle, c->variant, c->buf, c->n, md) != 1) {
            c->state = FAILED;
            return 0;
        }
        explicit_bzero(c->buf, c->n);
        memcpy(c->buf, md, c->size);
        explicit_bzero(md, sizeof md);
        c->n = c->size;
        c->handle = 0;
        c->state = FINISHED;
    }
    memcpy(out, c->buf, c->size);
    *outl = c->size;
    return 1;
}

static void gofips_sha2_ctx_free(void *dctx) {
    if (dctx == NULL) return;
    sha2_reset(dctx);
    free(dctx);
}

static void *gofips_sha2_ctx_dup(void *dctx) {
    sha2_ctx *s = dctx, *c;
    if (s == NULL || (c = sha2_newctx(s->variant, s->size)) == NULL) return NULL;
    if (s->handle != 0 && (c->handle = gofips_sha2_dup(s->handle, s->variant)) == 0) {
        free(c);
        return NULL;
    }
    c->state = s->state;
    c->n = s->n;
    memcpy(c->buf, s->buf, s->n);
    return c;
}

/* newctx and get_params differ per digest; the rest is shared. */
#define SHA2(name, variant, bytes, ...) \
    static void *gofips_##name##_newctx(void *provctx) { (void)provctx; return sha2_newctx(variant, bytes); } \
    const OSSL_DISPATCH gofips_##name##_dispatch[] = { \
        {OSSL_FUNC_DIGEST_NEWCTX, (OSSL_FUNC)gofips_##name##_newctx}, \
        {OSSL_FUNC_DIGEST_INIT, (OSSL_FUNC)gofips_sha2_ctx_init}, \
        {OSSL_FUNC_DIGEST_UPDATE, (OSSL_FUNC)gofips_sha2_ctx_update}, \
        {OSSL_FUNC_DIGEST_FINAL, (OSSL_FUNC)gofips_sha2_ctx_final}, \
        {OSSL_FUNC_DIGEST_DUPCTX, (OSSL_FUNC)gofips_sha2_ctx_dup}, \
        {OSSL_FUNC_DIGEST_FREECTX, (OSSL_FUNC)gofips_sha2_ctx_free}, \
        {OSSL_FUNC_DIGEST_GET_PARAMS, (OSSL_FUNC)gofips_##name##_get_params}, \
        __VA_ARGS__ \
        {0, NULL}, \
    }

/* gofips_digest_get_ctx_params (provider.go) also carries the evidence
 * parameters, for SHA-256 only. */
extern int gofips_sha2_get_params(int size, int block, OSSL_PARAM params[]);
extern int gofips_digest_get_ctx_params(void *dctx, OSSL_PARAM params[]);

#define SHA2_PARAMS(name, size, block) \
    static int gofips_##name##_get_params(OSSL_PARAM params[]) { return gofips_sha2_get_params(size, block, params); }

SHA2_PARAMS(sha224, 28, 64)
SHA2_PARAMS(sha256, 32, 64)
SHA2_PARAMS(sha384, 48, 128)
SHA2_PARAMS(sha512, 64, 128)
SHA2_PARAMS(sha512_224, 28, 128)
SHA2_PARAMS(sha512_256, 32, 128)

SHA2(sha224, 224, 28);
SHA2(sha256, 256, 32, {OSSL_FUNC_DIGEST_GET_CTX_PARAMS, (OSSL_FUNC)gofips_digest_get_ctx_params},);
SHA2(sha384, 384, 48);
SHA2(sha512, 512, 64);
SHA2(sha512_224, 512224, 28);
SHA2(sha512_256, 512256, 32);

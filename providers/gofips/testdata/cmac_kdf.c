/* cmac_kdf.c: CMAC, KBKDF, cSHAKE, and every approved hash in HMAC, HKDF
 * and PBKDF2, through gofips and checked against the default provider.
 *
 *   cmac     SP 800-38B examples; every message length up to 80 bytes and the
 *            64 KiB limit, one call and streamed; truncated tags; key and
 *            cipher parameters, copies, re-init, size queries; refusals.
 *   kbkdf    the module's counter KDF equals the default provider's KBKDF, or
 *            on OpenSSL 3.0, whose KBKDF has only 32-bit counters, SP 800-108
 *            computed from the default provider's CMAC; refusals of every
 *            other parameter.
 *   hashes   HMAC, HKDF (each mode) and PBKDF2 with the ten approved hashes.
 *   cshake   SP 800-185 examples; equal to the default provider's KMAC, which
 *            is cSHAKE over an encoded key, and on OpenSSL 4 to its cSHAKE.
 *
 * Build:  cc -o cmac_kdf cmac_kdf.c $(pkg-config --cflags --libs openssl)
 * Run:    GODEBUG=fips140=on ./cmac_kdf <dir containing gofips.so>
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <openssl/provider.h>

static OSSL_LIB_CTX *D, *G;
static int fails, checks;

#define CHECK(cond, ...) do { checks++; \
    if (cond) { printf("PASS: "); } else { printf("FAIL: "); fails++; } \
    printf(__VA_ARGS__); printf("\n"); ERR_clear_error(); } while (0)

#define UTF8(k, v) OSSL_PARAM_construct_utf8_string(k, (char *)(v), 0)
#define OCTETS(k, v, n) OSSL_PARAM_construct_octet_string(k, (void *)(v), n)
#define END OSSL_PARAM_construct_end()

static unsigned char KEY[33], MSG[65537];

static size_t unhex(const char *s, unsigned char *out) {
    size_t n = strlen(s) / 2;
    for (size_t i = 0; i < n; i++) sscanf(s + 2 * i, "%2hhx", &out[i]);
    return n;
}

/* ---- CMAC ---- */

static const char *CBC[] = {"AES-128-CBC", "AES-256-CBC"};
static const size_t KLEN[] = {16, 32};

static EVP_MAC_CTX *mac_ctx(OSSL_LIB_CTX *L, const char *name) {
    EVP_MAC *m = EVP_MAC_fetch(L, name, NULL);
    EVP_MAC_CTX *c = m ? EVP_MAC_CTX_new(m) : NULL;
    EVP_MAC_free(m);
    return c;
}

static int cmac_init(EVP_MAC_CTX *c, const char *cipher, const unsigned char *key, size_t klen) {
    OSSL_PARAM p[2] = {cipher ? UTF8("cipher", cipher) : END, END};
    return c && EVP_MAC_init(c, key, klen, p) == 1;
}

/* tag length, 0 on refusal; step 0 is one update */
static size_t cmac(OSSL_LIB_CTX *L, const char *cipher, const unsigned char *key, size_t klen,
                   const unsigned char *msg, size_t len, size_t step, unsigned char out[16]) {
    EVP_MAC_CTX *c = mac_ctx(L, "CMAC");
    size_t n = 0;
    int ok = cmac_init(c, cipher, key, klen);
    if (!step) ok = ok && EVP_MAC_update(c, msg, len) == 1;
    for (size_t i = 0; step && i < len; i += step)
        ok = ok && EVP_MAC_update(c, msg + i, len - i < step ? len - i : step) == 1;
    ok = ok && EVP_MAC_final(c, out, &n, 16) == 1;
    EVP_MAC_CTX_free(c);
    return ok ? n : 0;
}

static int cmac_same(const char *cipher, size_t klen, size_t len, size_t step) {
    unsigned char a[16], b[16];
    return cmac(D, cipher, KEY, klen, MSG, len, 0, a) == 16
           && cmac(G, cipher, KEY, klen, MSG, len, step, b) == 16 && memcmp(a, b, 16) == 0;
}

/* sizes as the context reports them: get_mac_size, the final size query, block size */
static int cmac_sizes(EVP_MAC_CTX *c, size_t want) {
    size_t q = 99;
    return EVP_MAC_CTX_get_mac_size(c) == want && EVP_MAC_final(c, NULL, &q, 0) == 1 && q == want;
}

static void case_cmac(void) {
    static const struct { const char *key, *tag[4]; } kat[] = {
        {"2b7e151628aed2a6abf7158809cf4f3c",
         {"bb1d6929e95937287fa37d129b756746", "070a16b46b4d4144f79bdd9dd04a287c",
          "dfa66747de9ae63030ca32611497c827", "51f0bebf7e3b9d92fc49741779363cfe"}},
        {"603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4",
         {"028962f61b7bf89efc6b551f4667d983", "28a7023f452e8f82bd4bf28d8c37c35c",
          "aaf3d8f1de5640c232f5b169b9c911e6", "e1992190549f6ed5696a2c056c315410"}},
    };
    static const size_t kl[] = {0, 16, 40, 64};
    unsigned char m[64], k[32], w[16], o[17], ref[16];
    size_t n;
    unhex("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51"
          "30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710", m);
    for (int i = 0; i < 2; i++) {
        int ok = 1;
        size_t klen = unhex(kat[i].key, k);
        for (int j = 0; j < 4; j++) {
            unhex(kat[i].tag[j], w);
            ok &= cmac(G, CBC[i], k, klen, m, kl[j], 0, o) == 16 && memcmp(o, w, 16) == 0;
        }
        CHECK(ok, "cmac: %s, the SP 800-38B examples", CBC[i]);
    }
    for (int i = 0; i < 2; i++) {
        const char *cn = CBC[i];
        size_t klen = KLEN[i];
        int one = 1, stream = 1;
        for (size_t l = 0; l <= 80; l++) {
            one &= cmac_same(cn, klen, l, 0);
            stream &= cmac_same(cn, klen, l, 1) && cmac_same(cn, klen, l, 7) && cmac_same(cn, klen, l, 16);
        }
        CHECK(one, "cmac: %s, messages of 0 to 80 bytes match the default provider", cn);
        CHECK(stream, "cmac: %s, the same streamed in 1, 7 and 16-byte updates", cn);
        CHECK(cmac_same(cn, klen, 65535, 0) && cmac_same(cn, klen, 65536, 0) && cmac_same(cn, klen, 65536, 1000),
              "cmac: %s, messages of 65535 and 65536 bytes", cn);

        /* over the limit: refused, and no tag for the part accepted */
        EVP_MAC_CTX *c = mac_ctx(G, "CMAC");
        CHECK(cmac_init(c, cn, KEY, klen) && EVP_MAC_update(c, MSG, 65537) != 1 && EVP_MAC_final(c, o, &n, 16) != 1,
              "cmac: %s, one update of 65537 bytes is refused, and so is final", cn);
        CHECK(EVP_MAC_init(c, NULL, 0, NULL) == 1 && EVP_MAC_update(c, MSG, 65536) == 1
              && EVP_MAC_update(c, MSG, 1) != 1 && EVP_MAC_update(c, MSG, 1) != 1 && EVP_MAC_final(c, o, &n, 16) != 1,
              "cmac: %s, a stream passing 65536 bytes is refused, and so is final", cn);
        cmac(D, cn, KEY, klen, MSG, 33, 0, ref);
        CHECK(EVP_MAC_init(c, NULL, 0, NULL) == 1 && EVP_MAC_update(c, MSG, 33) == 1
              && EVP_MAC_final(c, o, &n, 16) == 1 && memcmp(o, ref, 16) == 0,
              "cmac: %s, a re-init without a key recovers the context", cn);
        CHECK(EVP_MAC_final(c, o, &n, 16) != 1 && EVP_MAC_update(c, MSG, 1) != 1,
              "cmac: %s, final and update after final are refused", cn);

        /* a refused init changes nothing, mid-message */
        OSSL_PARAM bad[3] = {UTF8("cipher", CBC[1 - i]), UTF8("cipher", "AES-192-CBC"), END};
        int ok = EVP_MAC_init(c, NULL, 0, NULL) == 1 && EVP_MAC_update(c, MSG, 20) == 1;
        ok = ok && EVP_MAC_init(c, KEY, 15, NULL) != 1 && EVP_MAC_init(c, KEY, KLEN[1 - i], NULL) != 1
             && EVP_MAC_init(c, NULL, 0, bad) != 1 && EVP_MAC_CTX_set_params(c, bad) != 1;
        CHECK(ok && EVP_MAC_update(c, MSG + 20, 13) == 1 && EVP_MAC_final(c, o, &n, 16) == 1 && memcmp(o, ref, 16) == 0,
              "cmac: %s, refused inits and parameters leave the context as it was", cn);

        /* a copy taken mid-message is independent */
        unsigned char o2[16], ref2[16];
        cmac(D, cn, KEY, klen, MSG, 50, 0, ref2);
        ok = EVP_MAC_init(c, NULL, 0, NULL) == 1 && EVP_MAC_update(c, MSG, 20) == 1;
        EVP_MAC_CTX *d = ok ? EVP_MAC_CTX_dup(c) : NULL;
        ok = d && EVP_MAC_update(c, MSG + 20, 13) == 1 && EVP_MAC_update(d, MSG + 20, 30) == 1
             && EVP_MAC_final(c, o, &n, 16) == 1;
        EVP_MAC_CTX_free(c);
        ok = ok && EVP_MAC_final(d, o2, &n, 16) == 1;
        CHECK(ok && memcmp(o, ref, 16) == 0 && memcmp(o2, ref2, 16) == 0, "cmac: %s, a mid-message copy is independent", cn);
        EVP_MAC_CTX_free(d);

        /* truncated tags */
        ok = 1;
        for (size_t s = 1; s <= 16; s++) {
            c = mac_ctx(G, "CMAC");
            OSSL_PARAM p[3] = {UTF8("cipher", cn), OSSL_PARAM_construct_size_t("size", &s), END};
            memset(o, 0xAA, sizeof o);
            ok &= EVP_MAC_init(c, KEY, klen, p) == 1 && cmac_sizes(c, s) && EVP_MAC_update(c, MSG, 33) == 1
                  && EVP_MAC_final(c, o, &n, s) == 1 && n == s && memcmp(o, ref, s) == 0 && o[s] == 0xAA;
            EVP_MAC_CTX_free(c);
        }
        CHECK(ok, "cmac: %s, tags of 1 to 16 bytes are the leading bytes of the default provider's", cn);
    }

    /* parameters and size queries */
    EVP_MAC_CTX *g = mac_ctx(G, "CMAC"), *d = mac_ctx(D, "CMAC");
    size_t bs = 9;
    OSSL_PARAM q[2] = {OSSL_PARAM_construct_size_t("block-size", &bs), END};
    OSSL_PARAM pc[2] = {UTF8("cipher", "AES-256-CBC"), END};
    CHECK(EVP_MAC_CTX_get_mac_size(d) == EVP_MAC_CTX_get_mac_size(g) && cmac_sizes(g, 0), "cmac: size 0 before a key is set");
    CHECK(EVP_MAC_init(g, NULL, 0, NULL) != 1 && EVP_MAC_init(g, KEY, 16, NULL) != 1 && EVP_MAC_update(g, MSG, 1) != 1
          && EVP_MAC_final(g, o, &n, 16) != 1, "cmac: no cipher or no key set is refused");
    CHECK(EVP_MAC_CTX_set_params(g, pc) == 1 && EVP_MAC_CTX_set_params(d, pc) == 1 && cmac_sizes(g, 0) && cmac_sizes(d, 0),
          "cmac: size 0 with a cipher alone, as the default provider");
    CHECK(EVP_MAC_init(g, NULL, 0, NULL) != 1, "cmac: a cipher without a key is refused");
    CHECK(EVP_MAC_init(g, KEY, 32, NULL) == 1 && EVP_MAC_init(d, KEY, 32, NULL) == 1 && cmac_sizes(g, 16) && cmac_sizes(d, 16)
          && EVP_MAC_CTX_get_params(g, q) == 1 && bs == 16, "cmac: size and block size 16 once keyed");
    OSSL_PARAM p128[2] = {UTF8("cipher", "AES-128-CBC"), END};
    unsigned char r128[16];
    CHECK(EVP_MAC_CTX_set_params(g, p128) == 1 && EVP_MAC_update(g, MSG, 1) != 1 && EVP_MAC_final(g, o, &n, 16) != 1
          && EVP_MAC_init(g, NULL, 0, NULL) != 1 && EVP_MAC_init(g, KEY, 16, NULL) == 1 && EVP_MAC_update(g, MSG, 33) == 1
          && EVP_MAC_final(g, o, &n, 16) == 1 && cmac(D, "AES-128-CBC", KEY, 16, MSG, 33, 0, r128) == 16 && memcmp(o, r128, 16) == 0
          && EVP_MAC_CTX_set_params(g, pc) == 1,
          "cmac: after a cipher change, nothing is computed until a key for the new cipher is set");
    CHECK(EVP_MAC_CTX_set_params(g, NULL) == 1 && EVP_MAC_init(g, KEY, 32, NULL) == 1 && EVP_MAC_update(g, MSG, 33) == 1
          && EVP_MAC_final(g, o, &n, 15) != 1 && EVP_MAC_final(g, o, &n, 16) == 1 && memcmp(o, ref, 16) == 0,
          "cmac: cipher from set_params; NULL params; a short buffer is refused and can be retried");
    OSSL_PARAM pk[3] = {OCTETS("key", KEY, 16), UTF8("cipher", "aes128"), END};
    cmac(D, CBC[0], KEY, 16, MSG, 33, 0, ref);
    CHECK(EVP_MAC_init(g, NULL, 0, pk) == 1 && EVP_MAC_update(g, MSG, 33) == 1 && EVP_MAC_final(g, o, &n, 16) == 1
          && memcmp(o, ref, 16) == 0, "cmac: key as a parameter, before an aliased cipher name");
    CHECK(EVP_MAC_init(g, NULL, 0, NULL) == 1 && EVP_MAC_update(g, NULL, 0) == 1 && EVP_MAC_finalXOF(g, o, 17) != 1,
          "cmac: XOF output is refused");
    EVP_MAC_CTX_free(g);
    EVP_MAC_CTX_free(d);
    n = 0;
    CHECK(EVP_Q_mac(G, "CMAC", NULL, "AES-128-CBC", NULL, KEY, 16, MSG, 33, o, 16, &n) != NULL && n == 16
          && memcmp(o, ref, 16) == 0, "cmac: EVP_Q_mac");
    static const char *badc[] = {"AES-192-CBC", "AES-128-GCM", "AES-128-ECB", "AES-128-CTR", "DES-EDE3-CBC", "CAMELLIA-128-CBC", ""};
    for (size_t i = 0; i < sizeof badc / sizeof *badc; i++)
        CHECK(!cmac(G, badc[i], KEY, i ? 16 : 24, MSG, 16, 0, o), "cmac: cipher \"%s\" is refused", badc[i]);
    for (size_t s = 0; s <= 17; s += 17) {
        g = mac_ctx(G, "CMAC");
        OSSL_PARAM p[3] = {UTF8("cipher", CBC[0]), OSSL_PARAM_construct_size_t("size", &s), END};
        CHECK(EVP_MAC_init(g, KEY, 16, p) != 1, "cmac: a tag length of %zu is refused", s);
        EVP_MAC_CTX_free(g);
    }
}

/* ---- KBKDF ---- */

typedef struct {
    const char *mac, *cipher, *mode, *digest;
    size_t klen, label, context, seed, out;
    int r, use_l, sep; /* -1: not set */
} KB;

static const KB KB_OK = {"CMAC", "AES-256-CBC", "counter", NULL, 32, 1, 12, 0, 32, 16, 0, 1};
#define NONE ((size_t)-1)

static int kb_params(const KB *k, OSSL_PARAM *p, int *ints) {
    int n = 0;
    if (k->mac) p[n++] = UTF8("mac", k->mac);
    if (k->cipher) p[n++] = UTF8("cipher", k->cipher);
    if (k->digest) p[n++] = UTF8("digest", k->digest);
    if (k->mode) p[n++] = UTF8("mode", k->mode);
    if (k->klen != NONE) p[n++] = OCTETS("key", KEY, k->klen);
    if (k->label != NONE) p[n++] = OCTETS("salt", MSG + 1, k->label);
    if (k->context != NONE) p[n++] = OCTETS("info", MSG + 100, k->context);
    if (k->seed) p[n++] = OCTETS("seed", MSG, k->seed);
    ints[0] = k->r; ints[1] = k->use_l; ints[2] = k->sep;
    if (k->r >= 0) p[n++] = OSSL_PARAM_construct_int("r", &ints[0]);
    if (k->use_l >= 0) p[n++] = OSSL_PARAM_construct_int("use-l", &ints[1]);
    if (k->sep >= 0) p[n++] = OSSL_PARAM_construct_int("use-separator", &ints[2]);
    p[n] = END;
    return n;
}

static EVP_KDF_CTX *kdf_ctx(OSSL_LIB_CTX *L, const char *name) {
    EVP_KDF *k = EVP_KDF_fetch(L, name, NULL);
    EVP_KDF_CTX *c = k ? EVP_KDF_CTX_new(k) : NULL;
    EVP_KDF_free(k);
    return c;
}

static int kbkdf(OSSL_LIB_CTX *L, const KB *k, unsigned char *out) {
    OSSL_PARAM p[16];
    int ints[3];
    EVP_KDF_CTX *c = kdf_ctx(L, "KBKDF");
    kb_params(k, p, ints);
    int ok = c && EVP_KDF_derive(c, out, k->out, p) == 1;
    EVP_KDF_CTX_free(c);
    return ok;
}

/* SP 800-108 counter mode from the default provider's CMAC */
static int kb_ref(const char *cipher, size_t klen, unsigned char out[32]) {
    int ok = 1;
    for (int i = 1; i <= 2; i++) {
        unsigned char b[16] = {0, (unsigned char)i, MSG[1], 0};
        memcpy(b + 4, MSG + 100, 12);
        ok &= cmac(D, cipher, KEY, klen, b, 16, 0, out + 16 * (i - 1)) == 16;
    }
    return ok;
}

static void case_kbkdf(void) {
    static const char *ciphers[] = {"AES-128-CBC", "AES-192-CBC", "AES-256-CBC"};
    static const unsigned char labels[] = {0x00, 0x58, 0xff};
    unsigned char a[64], b[64], w[32];
    EVP_KDF_CTX *dc = kdf_ctx(D, "KBKDF");
    int has_r = OSSL_PARAM_locate_const(EVP_KDF_CTX_settable_params(dc), "r") != NULL;
    unsigned char keep = MSG[1];
    EVP_KDF_CTX_free(dc);
    printf("kbkdf: reference: SP 800-108 over the default provider's CMAC%s\n", has_r ? ", and its KBKDF" : " (its KBKDF has no 16-bit counter)");
    for (int i = 0; i < 3; i++) for (int j = 0; j < 3; j++) {
        KB k = KB_OK;
        k.cipher = ciphers[i];
        k.klen = 16 + 8 * i;
        MSG[1] = labels[j];
        CHECK(kb_ref(k.cipher, k.klen, w) && kbkdf(G, &k, a) && memcmp(a, w, 32) == 0
              && (!has_r || (kbkdf(D, &k, b) && memcmp(b, w, 32) == 0)),
              "kbkdf: CMAC with %s, label 0x%02x matches the default provider", k.cipher, labels[j]);
    }
    MSG[1] = keep;
    kb_ref("AES-256-CBC", 32, w);
    KB k = KB_OK;
    k.mode = NULL;
    k.sep = -1;
    CHECK(kbkdf(G, &k, a) && memcmp(a, w, 32) == 0, "kbkdf: mode and separator default to counter and on");

    OSSL_PARAM p[16];
    int ints[3];
    EVP_KDF_CTX *c = kdf_ctx(G, "KBKDF"), *d;
    kb_params(&KB_OK, p, ints);
    CHECK(EVP_KDF_derive(c, a, 32, NULL) != 1, "kbkdf: nothing set is refused");
    CHECK(EVP_KDF_CTX_get_kdf_size(c) == 32, "kbkdf: the output size is reported as 32");
    CHECK(EVP_KDF_CTX_set_params(c, p) == 1 && EVP_KDF_CTX_set_params(c, NULL) == 1 && EVP_KDF_derive(c, a, 32, NULL) == 1
          && memcmp(a, w, 32) == 0, "kbkdf: parameters from set_params, then NULL params");
    OSSL_PARAM bad[3] = {OCTETS("key", MSG, 32), UTF8("mode", "feedback"), END};
    CHECK(EVP_KDF_CTX_set_params(c, bad) != 1 && EVP_KDF_derive(c, a, 32, bad) != 1 && EVP_KDF_derive(c, a, 32, NULL) == 1
          && memcmp(a, w, 32) == 0, "kbkdf: refused parameters leave the context as it was");
    OSSL_PARAM two[3] = {OCTETS("info", MSG, 12), OCTETS("info", MSG, 12), END};
    CHECK(EVP_KDF_derive(c, a, 32, two) != 1, "kbkdf: two contexts in one call are refused");
    d = EVP_KDF_CTX_dup(c);
    EVP_KDF_CTX_reset(c);
    CHECK(EVP_KDF_derive(c, a, 32, NULL) != 1, "kbkdf: a reset context has no key");
    EVP_KDF_CTX_free(c);
    CHECK(d && EVP_KDF_derive(d, a, 32, NULL) == 1 && memcmp(a, w, 32) == 0, "kbkdf: a copy outlives the original's reset and free");
    EVP_KDF_CTX_free(d);

#define REFUSED(what, ...) do { KB r_ = KB_OK; __VA_ARGS__; CHECK(!kbkdf(G, &r_, a), "kbkdf: %s is refused", what); } while (0)
    REFUSED("a 32-bit counter", r_.r = 32);
    REFUSED("an 8-bit counter", r_.r = 8);
    REFUSED("the default counter length (32)", r_.r = -1);
    REFUSED("a length field", r_.use_l = 1);
    REFUSED("the default length field (on)", r_.use_l = -1);
    REFUSED("no separator", r_.sep = 0);
    REFUSED("an empty label", r_.label = 0);
    REFUSED("no label", r_.label = NONE);
    REFUSED("a 2-byte label", r_.label = 2);
    REFUSED("an 11-byte context", r_.context = 11);
    REFUSED("a 13-byte context", r_.context = 13);
    REFUSED("no context", r_.context = NONE);
    REFUSED("16 bytes of output", r_.out = 16);
    REFUSED("31 bytes of output", r_.out = 31);
    REFUSED("33 bytes of output", r_.out = 33);
    REFUSED("64 bytes of output", r_.out = 64);
    REFUSED("feedback mode", r_.mode = "feedback");
    REFUSED("a seed", r_.seed = 16);
    REFUSED("HMAC", r_.mac = "HMAC"; r_.cipher = NULL; r_.digest = "SHA2-256");
    REFUSED("KMAC", r_.mac = "KMAC128"; r_.cipher = NULL);
    REFUSED("no MAC", r_.mac = NULL);
    REFUSED("no cipher", r_.cipher = NULL);
    REFUSED("a GCM cipher", r_.cipher = "AES-256-GCM");
    REFUSED("a key shorter than the cipher's", r_.klen = 16);
    REFUSED("no key", r_.klen = NONE);
}

/* ---- HMAC, HKDF, PBKDF2 ---- */

static size_t hmac(OSSL_LIB_CTX *L, const char *md, unsigned char *out) {
    size_t n = 0;
    return EVP_Q_mac(L, "HMAC", NULL, md, NULL, KEY, 32, MSG, 200, out, 64, &n) ? n : 0;
}

/* HMAC as a key: EVP_DigestSign */
static size_t hmac_sign(OSSL_LIB_CTX *L, const char *md, unsigned char *out) {
    EVP_PKEY *k = EVP_PKEY_new_raw_private_key_ex(L, "HMAC", NULL, KEY, 32);
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    size_t n = 64;
    int ok = k && EVP_DigestSignInit_ex(c, NULL, md, L, NULL, k, NULL) == 1 && EVP_DigestSignUpdate(c, MSG, 200) == 1
             && EVP_DigestSignFinal(c, out, &n) == 1;
    EVP_MD_CTX_free(c);
    EVP_PKEY_free(k);
    return ok ? n : 0;
}

static int hkdf(OSSL_LIB_CTX *L, const char *md, int mode, unsigned char *out, size_t n) {
    EVP_KDF_CTX *c = kdf_ctx(L, "HKDF");
    OSSL_PARAM p[6] = {UTF8("digest", md), OSSL_PARAM_construct_int("mode", &mode), OCTETS("key", KEY, 32),
                       OCTETS("salt", MSG, 20), OCTETS("info", MSG + 50, 30), END};
    int ok = c && EVP_KDF_derive(c, out, n, p) == 1;
    EVP_KDF_CTX_free(c);
    return ok;
}

static int pbkdf2(OSSL_LIB_CTX *L, const char *md, unsigned char *out, size_t n) {
    EVP_KDF_CTX *c = kdf_ctx(L, "PBKDF2");
    unsigned int iter = 3;
    OSSL_PARAM p[5] = {UTF8("digest", md), OCTETS("pass", KEY, 20), OCTETS("salt", MSG, 16),
                       OSSL_PARAM_construct_uint("iter", &iter), END};
    int ok = c && EVP_KDF_derive(c, out, n, p) == 1;
    EVP_KDF_CTX_free(c);
    return ok;
}

static int tls_kdf(const char *name, const char *md, unsigned char *out, size_t n) {
    EVP_KDF_CTX *c = kdf_ctx(G, name);
    int extract = EVP_KDF_HKDF_MODE_EXTRACT_ONLY, t13 = strcmp(name, "TLS13-KDF") == 0;
    OSSL_PARAM p1[4] = {UTF8("digest", md), OCTETS("secret", KEY, 32), OCTETS("seed", MSG, 40), END};
    OSSL_PARAM p3[4] = {UTF8("digest", md), OCTETS("key", KEY, 32), OSSL_PARAM_construct_int("mode", &extract), END};
    int ok = c && EVP_KDF_derive(c, out, n, t13 ? p3 : p1) == 1;
    EVP_KDF_CTX_free(c);
    return ok;
}

static void case_hashes(void) {
    static const struct { const char *name, *alias; size_t size; } mds[] = {
        {"SHA2-224", "SHA224", 28}, {"SHA2-256", "SHA256", 32}, {"SHA2-384", "SHA384", 48}, {"SHA2-512", "SHA512", 64},
        {"SHA2-512/224", "SHA512-224", 28}, {"SHA2-512/256", "SHA512-256", 32},
        {"SHA3-224", "2.16.840.1.101.3.4.2.7", 28}, {"SHA3-256", "2.16.840.1.101.3.4.2.8", 32},
        {"SHA3-384", "2.16.840.1.101.3.4.2.9", 48}, {"SHA3-512", "2.16.840.1.101.3.4.2.10", 64}};
    unsigned char a[200], b[200];
    for (size_t i = 0; i < sizeof mds / sizeof *mds; i++) {
        const char *n = mds[i].name;
        size_t s = mds[i].size;
        CHECK(hmac(D, n, a) == s && hmac(G, n, b) == s && memcmp(a, b, s) == 0
              && hmac(G, mds[i].alias, b) == s && memcmp(a, b, s) == 0, "hashes: HMAC-%s (and as %s)", n, mds[i].alias);
        CHECK(hmac_sign(D, n, a) == s && hmac_sign(G, n, b) == s && memcmp(a, b, s) == 0, "hashes: HMAC-%s as a key, EVP_DigestSign", n);
        CHECK(hkdf(D, n, 0, a, 150) && hkdf(G, n, 0, b, 150) && memcmp(a, b, 150) == 0
              && hkdf(G, mds[i].alias, 0, b, 150) && memcmp(a, b, 150) == 0
              && hkdf(D, n, 1, a, s) && hkdf(G, n, 1, b, s) && memcmp(a, b, s) == 0
              && hkdf(D, n, 2, a, 150) && hkdf(G, n, 2, b, 150) && memcmp(a, b, 150) == 0,
              "hashes: HKDF-%s, extract and expand, extract, expand", n);
        CHECK(pbkdf2(D, n, a, 150) && pbkdf2(G, n, b, 150) && memcmp(a, b, 150) == 0
              && pbkdf2(G, mds[i].alias, b, 150) && memcmp(a, b, 150) == 0, "hashes: PBKDF2-HMAC-%s", n);
    }
    static const char *bad[] = {"SHA1", "MD5", "RIPEMD-160", "SM3", "BLAKE2B-512", "SHAKE-256", "KECCAK-256"};
    for (size_t i = 0; i < sizeof bad / sizeof *bad; i++)
        CHECK(!hmac(G, bad[i], b) && !hmac_sign(G, bad[i], b) && !hkdf(G, bad[i], 0, b, 32) && !pbkdf2(G, bad[i], b, 32),
              "hashes: %s is refused by HMAC, HKDF and PBKDF2", bad[i]);
    /* the TLS KDFs stay at the hashes tested for them */
    static const char *not_tls[] = {"SHA2-224", "SHA2-512/224", "SHA2-512/256", "SHA3-256", "SHA3-384"};
    CHECK(tls_kdf("TLS1-PRF", "SHA2-256", b, 48) && tls_kdf("TLS13-KDF", "SHA2-256", b, 32), "hashes: the TLS KDFs serve SHA2-256");
    for (size_t i = 0; i < sizeof not_tls / sizeof *not_tls; i++) {
        size_t s = strstr(not_tls[i], "224") ? 28 : strstr(not_tls[i], "384") ? 48 : 32;
        CHECK(!tls_kdf("TLS1-PRF", not_tls[i], b, 48) && !tls_kdf("TLS13-KDF", not_tls[i], b, s),
              "hashes: %s is refused by TLS1-PRF and TLS13-KDF", not_tls[i]);
    }
}

/* ---- cSHAKE ---- */

/* n 0: EVP_DigestFinal_ex, the default length. Returns the length or 0. */
static size_t cshake(OSSL_LIB_CTX *L, const char *name, const char *fn, const char *custom,
                     const unsigned char *in, size_t inl, unsigned char *out, size_t n) {
    EVP_MD *md = EVP_MD_fetch(L, name, NULL);
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    OSSL_PARAM p[3];
    unsigned int un = 0;
    int i = 0;
    if (fn) p[i++] = UTF8("function-name", fn);
    if (custom) p[i++] = UTF8("customization", custom);
    p[i] = END;
    int ok = md && EVP_DigestInit_ex2(c, md, p) == 1 && EVP_DigestUpdate(c, in, inl / 2) == 1
             && EVP_DigestUpdate(c, in + inl / 2, inl - inl / 2) == 1
             && (n ? EVP_DigestFinalXOF(c, out, n) : EVP_DigestFinal_ex(c, out, &un)) == 1;
    EVP_MD_CTX_free(c);
    EVP_MD_free(md);
    return ok ? (n ? n : un) : 0;
}

/* KMAC (SP 800-185 section 4) from gofips cSHAKE, against the default
 * provider's KMAC: a 32-byte key, len bytes of MSG, 64 bytes of output */
static int kmac_same(int variant, const char *custom, size_t len) {
    size_t rate = variant == 128 ? 168 : 136, n = 0, sz = 64;
    unsigned char *x = calloc(1, rate + len + 3), a[64], b[64];
    const unsigned char head[] = {1, (unsigned char)rate, 2, 1, 0}; /* left_encode(rate), left_encode(256) */
    const unsigned char tail[] = {2, 0, 2};                         /* right_encode(512) */
    memcpy(x, head, 5);
    memcpy(x + 5, KEY, 32);
    memcpy(x + rate, MSG, len);
    memcpy(x + rate + len, tail, 3);
    EVP_MAC_CTX *c = mac_ctx(D, variant == 128 ? "KMAC128" : "KMAC256");
    OSSL_PARAM p[3] = {OSSL_PARAM_construct_size_t("size", &sz), OCTETS("custom", custom, strlen(custom)), END};
    int ok = c && EVP_MAC_init(c, KEY, 32, p) == 1 && EVP_MAC_update(c, MSG, len) == 1 && EVP_MAC_final(c, a, &n, 64) == 1
             && n == 64 && cshake(G, variant == 128 ? "CSHAKE-128" : "CSHAKE-256", "KMAC", custom, x, rate + len + 3, b, 64) == 64
             && memcmp(a, b, 64) == 0;
    EVP_MAC_CTX_free(c);
    free(x);
    return ok;
}

static void case_cshake(void) {
    static const struct { const char *name, *shake, *out; } v[] = {
        {"CSHAKE-128", "SHAKE-128", "c1c36925b6409a04f1b504fcbca9d82b4017277cb5ed2b2065fc1d3814d5aaf5"},
        {"CSHAKE-256", "SHAKE-256", "d008828e2b80ac9d2218ffee1d070c48b8e4c87bff32c9699d5b6896eee0edd1"
                                    "64020e2be0560858d9c00c037e34a96937c561a74c412bb4c746469527281c8c"}};
    static const unsigned char x[4] = {0, 1, 2, 3};
    static unsigned char a[9000], b[9000];
    char s512[513];
    memset(s512, 's', 512);
    s512[512] = 0;
    EVP_MD *dm = EVP_MD_fetch(D, "CSHAKE-128", NULL);
    int has = dm != NULL;
    EVP_MD_free(dm);
    ERR_clear_error();
    printf("cshake: the default provider has %s\n", has ? "cSHAKE" : "no cSHAKE: SHAKE and KMAC are the reference");
    for (int i = 0; i < 2; i++) {
        const char *nm = v[i].name;
        size_t w = unhex(v[i].out, a);
        CHECK(cshake(G, nm, NULL, "Email Signature", x, 4, b, w) == w && memcmp(a, b, w) == 0, "cshake: %s, the SP 800-185 example", nm);
        CHECK(cshake(G, nm, NULL, "Email Signature", x, 4, b, 0) == w && memcmp(a, b, w) == 0, "cshake: %s, default output of %zu bytes", nm, w);
        CHECK(cshake(D, v[i].shake, NULL, NULL, MSG, 500, a, 333) == 333 && cshake(G, nm, "", "", MSG, 500, b, 333) == 333
              && memcmp(a, b, 333) == 0, "cshake: %s without strings is %s", nm, v[i].shake);
        int ok = 1;
        for (size_t l = 0; l < 400; l += 57) ok &= kmac_same(i ? 256 : 128, "", l) && kmac_same(i ? 256 : 128, "My Tagged Application", l);
        CHECK(ok, "cshake: %s computes the default provider's KMAC", nm);
        if (has) {
            static const char *fns[] = {"", "KMAC", "TupleHash", "ParallelHash", "TUPLEHASH"};
            ok = 1;
            for (int f = 0; f < 5; f++) for (int c = 0; c < 3; c++) {
                static const size_t outs[] = {2, 200, 8192};
                const char *cu = c == 0 ? "" : c == 1 ? "custom" : s512 + 1;
                ok &= cshake(D, nm, fns[f], cu, MSG, 1000, a, outs[c]) == outs[c]
                      && cshake(G, nm, fns[f], cu, MSG, 1000, b, outs[c]) == outs[c] && memcmp(a, b, outs[c]) == 0;
            }
            CHECK(ok, "cshake: %s matches the default provider's for each function name, customization and length", nm);
        }
        CHECK(!cshake(G, nm, NULL, NULL, x, 4, b, 1) && !cshake(G, nm, NULL, NULL, x, 4, b, 8193)
              && cshake(G, nm, NULL, NULL, x, 4, b, 2) == 2 && cshake(G, nm, NULL, NULL, x, 4, b, 8192) == 8192,
              "cshake: %s, output of 2 to 8192 bytes only", nm);
        CHECK(!cshake(G, nm, "MyHash", NULL, x, 4, b, 32) && !cshake(G, nm, "tuplehash", NULL, x, 4, b, 32),
              "cshake: %s, an unknown function name is refused", nm);
        CHECK(!cshake(G, nm, NULL, s512, x, 4, b, 32), "cshake: %s, a 512-byte customization is refused", nm);

        EVP_MD *md = EVP_MD_fetch(G, nm, NULL);
        EVP_MD_CTX *c = EVP_MD_CTX_new(), *d = EVP_MD_CTX_new();
        OSSL_PARAM cu[2] = {UTF8("customization", "Email Signature"), END}, late[2] = {UTF8("customization", "x"), END};
        CHECK(EVP_MD_get_size(md) == (int)w && EVP_MD_get_block_size(md) == (i ? 136 : 168) && (EVP_MD_get_flags(md) & EVP_MD_FLAG_XOF),
              "cshake: %s, size, block size and XOF flag", nm);
        unhex(v[i].out, a);
        CHECK(EVP_DigestInit_ex(c, md, NULL) == 1 && EVP_MD_CTX_set_params(c, cu) == 1 && EVP_DigestUpdate(c, x, 1) == 1
              && EVP_MD_CTX_set_params(c, late) != 1 && EVP_MD_CTX_copy_ex(d, c) == 1 && EVP_DigestUpdate(c, x + 2, 2) == 1
              && EVP_DigestUpdate(d, x + 1, 3) == 1 && EVP_DigestFinalXOF(d, b, w) == 1 && memcmp(a, b, w) == 0
              && EVP_DigestFinalXOF(c, b, w) == 1 && memcmp(a, b, w) != 0,
              "cshake: %s, a copy is independent; strings cannot change once data is hashed", nm);
        EVP_MD_CTX_free(c);
        EVP_MD_CTX_free(d);
        EVP_MD_free(md);
    }
}

/* every new algorithm is registered as approved */
static void case_fetch(void) {
    EVP_MAC *m = EVP_MAC_fetch(G, "CMAC", "fips=yes");
    EVP_KDF *k = EVP_KDF_fetch(G, "KBKDF", "fips=yes"), *ssh = EVP_KDF_fetch(G, "SSHKDF", NULL);
    EVP_MD *a = EVP_MD_fetch(G, "CSHAKE128", "fips=yes"), *b = EVP_MD_fetch(G, "CSHAKE256", "fips=yes");
    EVP_MAC *km = EVP_MAC_fetch(G, "KMAC-128", NULL);
    CHECK(m && k && a && b, "fetch: CMAC, KBKDF, cSHAKE-128 and cSHAKE-256 with fips=yes");
    CHECK(!ssh && !km, "fetch: SSHKDF and KMAC are not served");
    EVP_MAC_free(m);
    EVP_MAC_free(km);
    EVP_KDF_free(k);
    EVP_KDF_free(ssh);
    EVP_MD_free(a);
    EVP_MD_free(b);
}

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    setvbuf(stdout, NULL, _IOLBF, 0);
    for (size_t i = 0; i < sizeof KEY; i++) KEY[i] = (unsigned char)(i * 37 + 11);
    for (size_t i = 0; i < sizeof MSG; i++) MSG[i] = (unsigned char)(i * 131 + (i >> 8) + 5);
    D = OSSL_LIB_CTX_new();
    G = OSSL_LIB_CTX_new();
    OSSL_PROVIDER_set_default_search_path(G, argv[1]);
    if (!OSSL_PROVIDER_load(D, "default") || !OSSL_PROVIDER_load(G, "gofips")) {
        printf("FAIL: providers did not load\n");
        ERR_print_errors_fp(stdout);
        return 1;
    }
    case_fetch();
    case_cmac();
    case_kbkdf();
    case_hashes();
    case_cshake();
    if (fails) printf("CMACKDF: %d FAILED (%d checks)\n", fails, checks);
    else printf("CMACKDF: ALL PASS (%d checks)\n", checks);
    return fails != 0;
}

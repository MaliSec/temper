/* rsa_keygen_oaep.c: RSA key generation and RSA-OAEP through gofips, checked
 * against the default provider.
 *
 *   keygen   2048/3072/4096 bits, RSA and RSA-PSS: the keys pass the default
 *            provider's checks and sign; each way to set the parameters.
 *   oaep     every hash CAVP lists, each provider decrypting the other's
 *            ciphertext; labels, MGF1 hashes, message lengths.
 *   ctx      size queries, buffers, parameters read back, dup, re-init.
 *   refused  parameters CAVP did not test, SHA-1 (OpenSSL's default for
 *            OAEP), every other padding, unsuitable keys; decryption
 *            failures that all look the same.
 *   tls      TLS 1.2 RSA key exchange, refused on either end.
 *
 * Build:  cc -o rsa_keygen_oaep rsa_keygen_oaep.c $(pkg-config --cflags --libs openssl)
 * Run:    GODEBUG=fips140=on ./rsa_keygen_oaep <dir containing gofips.so>
 */
#define OPENSSL_SUPPRESS_DEPRECATED
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/provider.h>
#include <openssl/rsa.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

static OSSL_LIB_CTX *D, *G;
static OSSL_PROVIDER *GP;
static int fails, checks;

#define CHECK(cond, ...) do { checks++; \
    if (cond) { printf("PASS: "); } else { printf("FAIL: "); fails++; } \
    printf(__VA_ARGS__); printf("\n"); ERR_clear_error(); } while (0)

#define OAEP RSA_PKCS1_OAEP_PADDING
#define NMD 10
static const struct { const char *name; int len; } MDS[NMD] = {
    {"SHA2-256", 32}, {"SHA2-224", 28}, {"SHA2-384", 48}, {"SHA2-512", 64}, {"SHA2-512/224", 28}, {"SHA2-512/256", 32},
    {"SHA3-224", 28}, {"SHA3-256", 32}, {"SHA3-384", 48}, {"SHA3-512", 64}};
static const unsigned char MSG[] = "a key to be transported";
static const unsigned char LABEL[] = "label";

static long gofips_rsa_ops(void) {
    char *json = NULL;
    OSSL_PARAM p[2] = {OSSL_PARAM_construct_utf8_ptr("temperfips-ops", &json, 0), OSSL_PARAM_construct_end()};
    if (!OSSL_PROVIDER_get_params(GP, p) || json == NULL) return -1;
    const char *c = strstr(json, "\"rsa\":");
    return c ? atol(c + 6) : -1;
}

static EVP_PKEY *priv_in(OSSL_LIB_CTX *L, EVP_PKEY *k) {
    unsigned char *der = NULL;
    int n = k ? i2d_PrivateKey(k, &der) : 0;
    const unsigned char *p = der;
    EVP_PKEY *r = n > 0 ? d2i_AutoPrivateKey_ex(NULL, &p, n, L, NULL) : NULL;
    OPENSSL_free(der);
    return r;
}

static EVP_PKEY *pub_in(OSSL_LIB_CTX *L, EVP_PKEY *k) {
    unsigned char *der = NULL;
    int n = k ? i2d_PUBKEY(k, &der) : 0;
    const unsigned char *p = der;
    EVP_PKEY *r = n > 0 ? d2i_PUBKEY_ex(NULL, &p, n, L, NULL) : NULL;
    OPENSSL_free(der);
    return r;
}

static EVP_PKEY_CTX *gen_ctx(OSSL_LIB_CTX *L, const char *type) {
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(L, type, NULL);
    if (c && EVP_PKEY_keygen_init(c) == 1) return c;
    EVP_PKEY_CTX_free(c);
    return NULL;
}

/* e 0 leaves it unset */
static EVP_PKEY *gen(OSSL_LIB_CTX *L, const char *type, int bits, unsigned long e) {
    EVP_PKEY_CTX *c = gen_ctx(L, type);
    EVP_PKEY *k = NULL;
    BIGNUM *be = BN_new();
    BN_set_word(be, e);
    if (c && EVP_PKEY_CTX_set_rsa_keygen_bits(c, bits) == 1 && (!e || EVP_PKEY_CTX_set1_rsa_keygen_pubexp(c, be) == 1))
        EVP_PKEY_generate(c, &k);
    BN_free(be);
    EVP_PKEY_CTX_free(c);
    return k;
}

static int is_key(EVP_PKEY *k, int bits) {
    BIGNUM *e = NULL, *p = NULL, *q = NULL, *p3 = NULL;
    int ok = k && EVP_PKEY_get0_provider(k) == GP && EVP_PKEY_get_bits(k) == bits
             && EVP_PKEY_get_bn_param(k, OSSL_PKEY_PARAM_RSA_E, &e) && BN_is_word(e, 65537)
             && EVP_PKEY_get_bn_param(k, OSSL_PKEY_PARAM_RSA_FACTOR1, &p) && BN_num_bits(p) == bits / 2
             && EVP_PKEY_get_bn_param(k, OSSL_PKEY_PARAM_RSA_FACTOR2, &q) && BN_num_bits(q) == bits / 2
             && !EVP_PKEY_get_bn_param(k, OSSL_PKEY_PARAM_RSA_FACTOR3, &p3);
    BN_free(e); BN_free(p); BN_free(q); BN_free(p3);
    return ok;
}

/* signs in gofips, verifies in the default provider */
static int signs(EVP_PKEY *g, EVP_PKEY *d, int pad) {
    unsigned char sig[512];
    size_t n = sizeof sig;
    EVP_MD_CTX *m = EVP_MD_CTX_new(), *v = EVP_MD_CTX_new();
    EVP_PKEY_CTX *pc = NULL;
    int ok = g && d && EVP_DigestSignInit_ex(m, &pc, "SHA2-256", G, NULL, g, NULL) == 1
             && EVP_PKEY_CTX_set_rsa_padding(pc, pad) == 1 && EVP_DigestSign(m, sig, &n, MSG, sizeof MSG) == 1
             && EVP_DigestVerifyInit_ex(v, &pc, "SHA2-256", D, NULL, d, NULL) == 1
             && EVP_PKEY_CTX_set_rsa_padding(pc, pad) == 1 && EVP_DigestVerify(v, sig, n, MSG, sizeof MSG) == 1;
    EVP_MD_CTX_free(m); EVP_MD_CTX_free(v);
    return ok;
}

static int calls;
static int progress(EVP_PKEY_CTX *c) { (void)c; calls++; return 1; }

static void case_keygen(void) {
    static const char *types[] = {"RSA", "RSA-PSS"};
    long o = gofips_rsa_ops();
    for (int t = 0; t < 2; t++)
        for (int bits = 2048; bits <= 4096; bits += 1024) {
            EVP_PKEY *a = gen(G, types[t], bits, 0), *b = gen(G, types[t], bits, 65537), *d = priv_in(D, a);
            CHECK(is_key(a, bits) && is_key(b, bits) && EVP_PKEY_is_a(a, types[t]) && EVP_PKEY_eq(a, b) != 1,
                  "keygen %s %d: two primes of half the size, e = 65537, a new key each time", types[t], bits);
            EVP_PKEY_CTX *c = d ? EVP_PKEY_CTX_new_from_pkey(D, d, NULL) : NULL;
            CHECK(c && EVP_PKEY_check(c) == 1 && EVP_PKEY_pairwise_check(c) == 1,
                  "keygen %s %d: the default provider's key checks pass", types[t], bits);
            EVP_PKEY_CTX_free(c);
            c = a ? EVP_PKEY_CTX_new_from_pkey(G, a, NULL) : NULL;
            CHECK(c && EVP_PKEY_check(c) == 1, "keygen %s %d: gofips's key checks pass", types[t], bits);
            EVP_PKEY_CTX_free(c);
            CHECK(signs(a, d, RSA_PKCS1_PSS_PADDING) && signs(a, d, RSA_PKCS1_PADDING) == (t == 0),
                  "keygen %s %d: the key signs, with %s", types[t], bits, t ? "PSS only" : "both paddings");
            EVP_PKEY_free(a); EVP_PKEY_free(b); EVP_PKEY_free(d);
        }
    CHECK(gofips_rsa_ops() - o >= 12 + 9, "keygen: ran in the Go module (%ld operations)", gofips_rsa_ops() - o);

    EVP_PKEY *k = NULL;
    EVP_PKEY_CTX *c = gen_ctx(G, "RSA");
    CHECK(c && EVP_PKEY_keygen(c, &k) == 1 && is_key(k, 2048), "keygen: 2048 bits by default");
    EVP_PKEY_free(k); k = NULL;
    CHECK(c && EVP_PKEY_CTX_ctrl_str(c, "rsa_keygen_bits", "3072") == 1 && EVP_PKEY_CTX_ctrl_str(c, "rsa_keygen_pubexp", "65537") == 1
          && EVP_PKEY_CTX_ctrl_str(c, "rsa_keygen_primes", "2") == 1 && EVP_PKEY_generate(c, &k) == 1 && is_key(k, 3072),
          "keygen: the options of openssl genpkey");
    EVP_PKEY_free(k); k = NULL;
    unsigned int bits = 2048;
    size_t primes = 2;
    unsigned char e[4] = {1, 0, 1, 0};
    OSSL_PARAM p[4] = {OSSL_PARAM_construct_uint("bits", &bits), OSSL_PARAM_construct_size_t("primes", &primes),
                       OSSL_PARAM_construct_BN("e", e, sizeof e), OSSL_PARAM_construct_end()};
    CHECK(c && EVP_PKEY_CTX_set_params(c, p) == 1 && EVP_PKEY_generate(c, &k) == 1 && is_key(k, 2048),
          "keygen: an OSSL_PARAM array");
    EVP_PKEY_free(k); k = NULL;
    /* ClickHouse's name for the exponent */
    p[2] = OSSL_PARAM_construct_BN("pubexp", e, 3);
    CHECK(c && EVP_PKEY_CTX_set_params(c, p) == 1 && EVP_PKEY_generate(c, &k) == 1 && is_key(k, 2048), "keygen: pubexp = 65537");
    e[0] = 3; e[2] = 0;
    CHECK(c && EVP_PKEY_CTX_set_params(c, p) != 1, "refused: pubexp = 3");
    e[0] = 1; e[2] = 1;
    p[2] = OSSL_PARAM_construct_BN("e", e, sizeof e);
    if (c) EVP_PKEY_CTX_set_cb(c, progress);
    EVP_PKEY *k2 = NULL;
    CHECK(c && EVP_PKEY_generate(c, &k2) == 1 && is_key(k2, 2048) && calls == 0, "keygen: a progress callback is accepted and not called");
    EVP_PKEY_free(k2); k2 = NULL;

    /* refused settings change nothing */
    bits = 4096; e[0] = 3; e[2] = 0;
    CHECK(c && EVP_PKEY_CTX_set_rsa_keygen_bits(c, 3072) == 1 && EVP_PKEY_CTX_set_rsa_keygen_bits(c, 1024) != 1
          && EVP_PKEY_CTX_set_params(c, p) != 1 && EVP_PKEY_generate(c, &k2) == 1 && is_key(k2, 3072),
          "keygen: refused parameters leave the earlier ones in place");
    EVP_PKEY_free(k2); k2 = NULL;
    EVP_PKEY_CTX_free(c);

    c = EVP_PKEY_CTX_new_from_pkey(G, k, NULL);
    CHECK(c && EVP_PKEY_keygen_init(c) == 1 && EVP_PKEY_keygen(c, &k2) == 1 && is_key(k2, 2048) && EVP_PKEY_eq(k, k2) != 1,
          "keygen: from a context holding a key");
    EVP_PKEY_free(k2); k2 = NULL;
    CHECK(c && EVP_PKEY_paramgen_init(c) != 1, "refused: parameter generation, as in the default provider");
    EVP_PKEY_CTX_free(c);
    EVP_PKEY_free(k);

    OSSL_LIB_CTX *old = OSSL_LIB_CTX_set0_default(G);
    k = EVP_RSA_gen(2048);
    CHECK(is_key(k, 2048), "keygen: EVP_RSA_gen");
    EVP_PKEY_free(k);
    k = EVP_RSA_gen(1024);
    CHECK(!k, "refused: EVP_RSA_gen with 1024 bits");
    OSSL_LIB_CTX_set0_default(old);

    static const int sizes[] = {512, 1024, 2047, 2049, 2560, 6144, 8192};
    for (int i = 0; i < 7; i++) {
        k = gen(G, i & 1 ? "RSA-PSS" : "RSA", sizes[i], 0);
        CHECK(!k, "refused: a %d-bit key", sizes[i]);
        EVP_PKEY_free(k);
    }
    static const unsigned long es[] = {1, 3, 17, 65536, 65539};
    for (int i = 0; i < 5; i++) {
        k = gen(G, "RSA", 2048, es[i]);
        CHECK(!k, "refused: e = %lu", es[i]);
        EVP_PKEY_free(k);
    }
    c = gen_ctx(G, "RSA");
    CHECK(c && EVP_PKEY_CTX_set_rsa_keygen_primes(c, 3) != 1 && EVP_PKEY_CTX_ctrl_str(c, "rsa_keygen_primes", "4") != 1,
          "refused: more than two primes");
    BIGNUM *big = BN_new();
    BN_set_bit(big, 64); BN_add_word(big, 65537); /* 65537 in its low 64 bits */
    CHECK(c && EVP_PKEY_CTX_set1_rsa_keygen_pubexp(c, big) != 1, "refused: e = 2^64 + 65537");
    BN_free(big);
    EVP_PKEY_CTX_free(c);
    c = gen_ctx(G, "RSA-PSS");
    CHECK(c && EVP_PKEY_CTX_set_rsa_pss_keygen_md(c, EVP_sha256()) != 1 && EVP_PKEY_CTX_set_rsa_pss_keygen_saltlen(c, 32) != 1,
          "refused: RSA-PSS restrictions, which would not be enforced");
    EVP_PKEY_CTX_free(c);
}

/* a ctx set up for OAEP; md, mgf1 and label may be NULL */
static EVP_PKEY_CTX *oaep(OSSL_LIB_CTX *L, EVP_PKEY *k, int enc, const char *md, const char *mgf1, const unsigned char *label, int ll) {
    EVP_PKEY_CTX *c = k ? EVP_PKEY_CTX_new_from_pkey(L, k, NULL) : NULL;
    unsigned char *l = label ? OPENSSL_memdup(label, ll) : NULL;
    if (c && (enc ? EVP_PKEY_encrypt_init(c) : EVP_PKEY_decrypt_init(c)) == 1 && EVP_PKEY_CTX_set_rsa_padding(c, OAEP) == 1
        && (!md || EVP_PKEY_CTX_set_rsa_oaep_md_name(c, md, NULL) == 1)
        && (!mgf1 || EVP_PKEY_CTX_set_rsa_mgf1_md_name(c, mgf1, NULL) == 1)
        && (!l || EVP_PKEY_CTX_set0_rsa_oaep_label(c, l, ll) == 1)) return c;
    OPENSSL_free(l);
    EVP_PKEY_CTX_free(c);
    return NULL;
}

/* 0 on refusal */
static size_t crypt(EVP_PKEY_CTX *c, int enc, const unsigned char *in, size_t n, unsigned char *out) {
    size_t q = 0, r = 512;
    return c && (enc ? EVP_PKEY_encrypt : EVP_PKEY_decrypt)(c, NULL, &q, in, n) == 1 && q <= 512
                   && (enc ? EVP_PKEY_encrypt : EVP_PKEY_decrypt)(c, out, &r, in, n) == 1 ? r : 0;
}

static size_t enc(OSSL_LIB_CTX *L, EVP_PKEY *k, const char *md, const char *mgf1, const unsigned char *label, int ll,
                  const unsigned char *m, size_t n, unsigned char *out) {
    EVP_PKEY_CTX *c = oaep(L, k, 1, md, mgf1, label, ll);
    size_t r = crypt(c, 1, m, n, out);
    EVP_PKEY_CTX_free(c);
    return r;
}

/* decrypts to exactly m */
static int dec_is(OSSL_LIB_CTX *L, EVP_PKEY *k, const char *md, const char *mgf1, const unsigned char *label, int ll,
                  const unsigned char *ct, size_t cl, const unsigned char *m, size_t n) {
    unsigned char out[512];
    size_t r = sizeof out;
    EVP_PKEY_CTX *c = cl ? oaep(L, k, 0, md, mgf1, label, ll) : NULL;
    int ok = c && EVP_PKEY_decrypt(c, out, &r, ct, cl) == 1 && r == n && memcmp(out, m, n) == 0;
    EVP_PKEY_CTX_free(c);
    return ok;
}

static void case_oaep(EVP_PKEY *d2048) {
    unsigned char a[512], b[512], big[512];
    memset(big, 0x5a, sizeof big);
    long o = gofips_rsa_ops();
    for (int bits = 2048; bits <= 4096; bits += 1024) {
        EVP_PKEY *own = bits == 2048 ? NULL : gen(D, "RSA", bits, 0), *d = own ? own : d2048;
        EVP_PKEY *g = priv_in(G, d), *gpub = pub_in(G, d);
        for (int i = 0; i < NMD; i++) {
            const char *md = MDS[i].name;
            size_t na = enc(G, gpub, md, NULL, NULL, 0, MSG, sizeof MSG, a), nb = enc(D, d, md, NULL, NULL, 0, MSG, sizeof MSG, b);
            CHECK(na == (size_t)bits / 8 && nb == na && dec_is(D, d, md, NULL, NULL, 0, a, na, MSG, sizeof MSG)
                  && dec_is(G, g, md, NULL, NULL, 0, b, nb, MSG, sizeof MSG) && dec_is(G, g, md, NULL, NULL, 0, a, na, MSG, sizeof MSG),
                  "oaep %d %s: each provider decrypts the other's", bits, md);
            na = enc(G, g, md, NULL, LABEL, 5, MSG, sizeof MSG, a), nb = enc(D, d, md, NULL, LABEL, 5, MSG, sizeof MSG, b);
            CHECK(dec_is(D, d, md, NULL, LABEL, 5, a, na, MSG, sizeof MSG) && dec_is(G, g, md, NULL, LABEL, 5, b, nb, MSG, sizeof MSG),
                  "oaep %d %s: with a label", bits, md);
            size_t max = (size_t)bits / 8 - 2 * MDS[i].len - 2;
            na = enc(G, gpub, md, NULL, NULL, 0, big, max, a), nb = enc(D, d, md, NULL, NULL, 0, big, max, b);
            CHECK(dec_is(D, d, md, NULL, NULL, 0, a, na, big, max) && dec_is(G, g, md, NULL, NULL, 0, b, nb, big, max)
                  && !enc(G, gpub, md, NULL, NULL, 0, big, max + 1, a) && !enc(D, d, md, NULL, NULL, 0, big, max + 1, a),
                  "oaep %d %s: the longest message, %zu bytes; one more is refused", bits, md, max);
        }
        EVP_PKEY_free(g); EVP_PKEY_free(gpub); EVP_PKEY_free(own);
    }
    EVP_PKEY *g = priv_in(G, d2048), *kg = gen(G, "RSA", 2048, 0), *kd = priv_in(D, kg);
    for (int i = 0; i < NMD; i++) {
        const char *md = MDS[i].name, *mgf1 = MDS[(i + 3) % NMD].name;
        size_t na = enc(G, g, md, mgf1, NULL, 0, MSG, sizeof MSG, a), nb = enc(D, d2048, md, mgf1, NULL, 0, MSG, sizeof MSG, b);
        CHECK(dec_is(D, d2048, md, mgf1, NULL, 0, a, na, MSG, sizeof MSG) && dec_is(G, g, md, mgf1, NULL, 0, b, nb, MSG, sizeof MSG)
              && !dec_is(G, g, md, NULL, NULL, 0, b, nb, MSG, sizeof MSG), "oaep %s with MGF1 %s", md, mgf1);
    }
    size_t na = enc(G, g, "SHA2-256", NULL, NULL, 0, MSG, 0, a), nb = enc(D, d2048, "SHA2-256", NULL, NULL, 0, MSG, 0, b);
    CHECK(dec_is(D, d2048, "SHA2-256", NULL, NULL, 0, a, na, MSG, 0) && dec_is(G, g, "SHA2-256", NULL, NULL, 0, b, nb, MSG, 0),
          "oaep: an empty message");
    na = enc(G, g, "SHA2-256", NULL, NULL, 0, MSG, sizeof MSG, a), nb = enc(G, g, "SHA2-256", NULL, NULL, 0, MSG, sizeof MSG, b);
    CHECK(na && na == nb && memcmp(a, b, na) != 0, "oaep: two encryptions of a message differ");
    na = enc(G, kg, "SHA2-256", NULL, NULL, 0, MSG, sizeof MSG, a), nb = enc(D, kd, "SHA2-256", NULL, NULL, 0, MSG, sizeof MSG, b);
    CHECK(dec_is(D, kd, "SHA2-256", NULL, NULL, 0, a, na, MSG, sizeof MSG) && dec_is(G, kg, "SHA2-256", NULL, NULL, 0, b, nb, MSG, sizeof MSG),
          "oaep: with a key gofips generated");
    static const char *alias[] = {"SHA256", "sha-256", "2.16.840.1.101.3.4.2.1"};
    for (int i = 0; i < 3; i++)
        CHECK(dec_is(G, g, alias[i], NULL, NULL, 0, a, enc(G, g, "SHA2-256", NULL, NULL, 0, MSG, sizeof MSG, a), MSG, sizeof MSG),
              "oaep: the digest named %s", alias[i]);
    CHECK(gofips_rsa_ops() - o >= 200, "oaep: ran in the Go module (%ld operations)", gofips_rsa_ops() - o);
    EVP_PKEY_free(g); EVP_PKEY_free(kg); EVP_PKEY_free(kd);
}

/* the settings a ctx reports, as text */
static void report(EVP_PKEY_CTX *c, char *out, size_t cap) {
    int pad = -1, ll;
    char md[64] = "?", mgf1[64] = "?";
    unsigned char *l = NULL;
    EVP_PKEY_CTX_get_rsa_padding(c, &pad);
    EVP_PKEY_CTX_get_rsa_oaep_md_name(c, md, sizeof md);
    EVP_PKEY_CTX_get_rsa_mgf1_md_name(c, mgf1, sizeof mgf1);
    ll = EVP_PKEY_CTX_get0_rsa_oaep_label(c, &l);
    snprintf(out, cap, "pad=%d md=%s mgf1=%s label=%d:%.*s", pad, md, mgf1, ll, ll > 0 ? ll : 0, l ? (char *)l : "");
    ERR_clear_error();
}

/* the same through OSSL_PARAMs: OpenSSL 3.0's OAEP helpers crash on a
 * duplicate, with the default provider too */
static void report_params(EVP_PKEY_CTX *c, char *out, size_t cap) {
    int pad = -1;
    char md[64] = "?", mgf1[64] = "?";
    void *l = NULL;
    OSSL_PARAM p[5] = {OSSL_PARAM_construct_int("pad-mode", &pad), OSSL_PARAM_construct_utf8_string("digest", md, sizeof md),
                       OSSL_PARAM_construct_utf8_string("mgf1-digest", mgf1, sizeof mgf1),
                       OSSL_PARAM_construct_octet_ptr("oaep-label", &l, 0), OSSL_PARAM_construct_end()};
    if (!c || EVP_PKEY_CTX_get_params(c, p) != 1) l = NULL;
    int ll = l ? (int)p[3].return_size : 0;
    snprintf(out, cap, "pad=%d md=%s mgf1=%s label=%d:%.*s", pad, md, mgf1, ll, ll, l ? (char *)l : "");
    ERR_clear_error();
}

static void case_ctx(EVP_PKEY *d) {
    unsigned char ct[512], out[512], canary[512];
    char ra[256], rb[256];
    EVP_PKEY *g = priv_in(G, d);
    size_t n = enc(D, d, "SHA2-256", "SHA2-384", LABEL, 5, MSG, sizeof MSG, ct), q;
    memset(canary, 0xAA, sizeof canary);
    for (int e = 1; e >= 0; e--) {
        EVP_PKEY_CTX *c = oaep(G, g, e, "SHA2-256", "SHA2-384", LABEL, 5), *cd = oaep(D, d, e, "SHA2-256", "SHA2-384", LABEL, 5);
        const unsigned char *in = e ? MSG : ct;
        size_t inl = e ? sizeof MSG : n;
        const char *what = e ? "encrypt" : "decrypt";
        int (*op)(EVP_PKEY_CTX *, unsigned char *, size_t *, const unsigned char *, size_t) = e ? EVP_PKEY_encrypt : EVP_PKEY_decrypt;
        int (*init)(EVP_PKEY_CTX *, const OSSL_PARAM *) = e ? EVP_PKEY_encrypt_init_ex : EVP_PKEY_decrypt_init_ex;
        CHECK(c && cd, "ctx %s: set up in both providers", what);
        if (!c || !cd) continue;
        report(c, ra, sizeof ra); report(cd, rb, sizeof rb);
        CHECK(strcmp(ra, rb) == 0, "ctx %s: settings read back as in the default provider (%s)", what, ra);
        q = 0;
        CHECK(op(c, NULL, &q, NULL, 0) == 1 && q == 256, "ctx %s: a size query without input", what);
        memcpy(out, canary, sizeof out);
        q = 255;
        CHECK(op(c, out, &q, in, inl) != 1 && memcmp(out, canary, sizeof out) == 0, "ctx %s: a 255-byte buffer is refused, nothing written", what);
        q = sizeof out;
        CHECK(op(c, out, &q, NULL, 16) != 1 && op(c, out, &q, in, inl) == 1, "ctx %s: input NULL with a length is refused, and the ctx still works", what);

        /* refused settings change nothing */
        OSSL_PARAM p[3] = {OSSL_PARAM_construct_utf8_string("digest", "SHA2-512", 0), OSSL_PARAM_construct_utf8_string("mgf1-digest", "SHA1", 0),
                           OSSL_PARAM_construct_end()};
        CHECK(EVP_PKEY_CTX_set_params(c, p) != 1 && EVP_PKEY_CTX_set_rsa_oaep_md_name(c, "SHA1", NULL) != 1
              && EVP_PKEY_CTX_set_rsa_padding(c, RSA_PKCS1_PADDING) != 1, "ctx %s: refused settings", what);
        report(c, rb, sizeof rb);
        q = sizeof out;
        CHECK(strcmp(ra, rb) == 0 && op(c, out, &q, in, inl) == 1, "ctx %s: which leave the ctx as it was", what);

        EVP_PKEY_CTX *dup = EVP_PKEY_CTX_dup(c);
        OSSL_PARAM lp[2] = {OSSL_PARAM_construct_octet_string("oaep-label", (void *)"other", 5), OSSL_PARAM_construct_end()};
        CHECK(dup && EVP_PKEY_CTX_set_params(c, lp) == 1, "ctx %s: a duplicate, then another label in the original", what);
        report_params(dup, rb, sizeof rb);
        q = sizeof out;
        CHECK(strcmp(ra, rb) == 0 && dup && op(dup, out, &q, in, inl) == 1
              && (e ? dec_is(D, d, "SHA2-256", "SHA2-384", LABEL, 5, out, q, MSG, sizeof MSG) : q == sizeof MSG && memcmp(out, MSG, q) == 0),
              "ctx %s: the duplicate keeps its settings and works", what);

        /* init with parameters, and a second init starts afresh */
        OSSL_PARAM full[5] = {OSSL_PARAM_construct_utf8_string("pad-mode", "oaep", 0), OSSL_PARAM_construct_utf8_string("digest", "SHA2-256", 0),
                              OSSL_PARAM_construct_utf8_string("mgf1-digest", "SHA2-384", 0),
                              OSSL_PARAM_construct_octet_string("oaep-label", (void *)LABEL, 5), OSSL_PARAM_construct_end()};
        q = sizeof out;
        CHECK(init(c, full) == 1 && op(c, out, &q, in, inl) == 1, "ctx %s: init with an OSSL_PARAM array", what);
        q = sizeof out;
        CHECK(init(c, NULL) == 1 && op(c, out, &q, in, inl) != 1 && op(c, NULL, &q, in, inl) != 1,
              "ctx %s: init again, without parameters, forgets the settings and refuses to run", what);
        CHECK(init(c, p) != 1, "ctx %s: init with refused parameters fails", what);
        q = sizeof out;
        CHECK(init(c, full) == 1 && op(c, out, &q, in, inl) == 1, "ctx %s: and a good init after it works", what);
        unsigned char *none = NULL;
        CHECK(EVP_PKEY_CTX_set0_rsa_oaep_label(c, NULL, 0) == 1 && EVP_PKEY_CTX_get0_rsa_oaep_label(c, &none) == 0 && none == NULL,
              "ctx %s: an empty label replaces the label", what);
        EVP_PKEY_CTX_free(c);
        q = sizeof out;
        CHECK(dup && op(dup, out, &q, in, inl) == 1, "ctx %s: the duplicate works after the original is freed", what);
        EVP_PKEY_CTX_free(dup); EVP_PKEY_CTX_free(cd);
    }
    EVP_PKEY_CTX *c = oaep(G, g, 0, "SHA2-256", "SHA2-384", LABEL, 5);
    EVP_PKEY_free(g);
    CHECK(crypt(c, 0, ct, n, out) == sizeof MSG && memcmp(out, MSG, sizeof MSG) == 0, "ctx decrypt: works after the caller frees the key");
    EVP_PKEY_CTX_free(c);
}

static void case_refused(EVP_PKEY *d) {
    unsigned char ct[600], bad[600], out[512], canary[512];
    EVP_PKEY *g = priv_in(G, d), *gpub = pub_in(G, d);
    memset(canary, 0xAA, sizeof canary);

    CHECK(enc(D, d, NULL, NULL, NULL, 0, MSG, sizeof MSG, ct) && !enc(G, g, NULL, NULL, NULL, 0, MSG, sizeof MSG, out),
          "refused: encryption with no digest set (the default provider uses SHA-1)");
    CHECK(dec_is(D, d, "SHA1", NULL, NULL, 0, ct, 256, MSG, sizeof MSG) && !dec_is(G, g, NULL, NULL, NULL, 0, ct, 256, MSG, sizeof MSG),
          "refused: decryption with no digest set");
    static const char *mds[] = {"SHA1", "MD5", "SHA2-256/192", "SHAKE256", "RIPEMD160", ""};
    for (int i = 0; i < 6; i++)
        CHECK(!enc(G, g, mds[i], NULL, NULL, 0, MSG, sizeof MSG, out) && !enc(G, g, "SHA2-256", mds[i], NULL, 0, MSG, sizeof MSG, out)
              && !dec_is(G, g, mds[i], NULL, NULL, 0, ct, 256, MSG, sizeof MSG), "refused: \"%s\" as digest or MGF1 digest", mds[i]);
    static const struct { int pad; const char *what; } pads[] = {{RSA_PKCS1_PADDING, "PKCS#1 v1.5"}, {RSA_NO_PADDING, "none"},
        {RSA_X931_PADDING, "X9.31"}, {RSA_PKCS1_PSS_PADDING, "PSS"}, {7, "PKCS#1 v1.5 for TLS"}};
    for (int e = 1; e >= 0; e--) {
        EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_pkey(G, g, NULL);
        int pad = 0;
        size_t q = sizeof out;
        CHECK(c && (e ? EVP_PKEY_encrypt_init(c) : EVP_PKEY_decrypt_init(c)) == 1 && EVP_PKEY_CTX_get_rsa_padding(c, &pad) > 0
              && pad == RSA_PKCS1_PADDING && (e ? EVP_PKEY_encrypt : EVP_PKEY_decrypt)(c, NULL, &q, ct, 256) != 1
              && (e ? EVP_PKEY_encrypt : EVP_PKEY_decrypt)(c, out, &q, ct, e ? 16 : 256) != 1,
              "refused: %s with no padding set, which means PKCS#1 v1.5", e ? "encryption" : "decryption");
        for (int i = 0; i < 5; i++) CHECK(c && EVP_PKEY_CTX_set_rsa_padding(c, pads[i].pad) != 1, "refused: %s with padding %s",
                                          e ? "encryption" : "decryption", pads[i].what);
        EVP_PKEY_CTX_free(c);
    }

    /* every failed decryption looks the same */
    size_t n = enc(D, d, "SHA2-256", NULL, LABEL, 5, MSG, sizeof MSG, ct);
    EVP_PKEY *other = gen(G, "RSA", 2048, 0);
    BIGNUM *bn = NULL;
    EVP_PKEY_get_bn_param(d, OSSL_PKEY_PARAM_RSA_N, &bn);
    static const char *what[] = {"control", "a changed first byte", "a changed last byte", "a wrong label", "a wrong digest",
        "a wrong MGF1 digest", "the wrong key", "zeros", "the modulus", "one byte short", "one byte long", "empty"};
    unsigned long err0 = 0;
    for (int i = 0; i < 12; i++) {
        size_t bl = n, q = sizeof out;
        memset(bad, 0, sizeof bad);
        memcpy(bad, ct, n);
        if (i == 1) bad[1] ^= 1;
        if (i == 2) bad[n - 1] ^= 1;
        if (i == 7) memset(bad, 0, n);
        if (i == 8) BN_bn2bin(bn, bad);
        if (i == 9) bl--;
        if (i == 10) bl++;
        if (i == 11) bl = 0;
        EVP_PKEY_CTX *c = oaep(G, i == 6 ? other : g, 0, i == 4 ? "SHA2-512/256" : "SHA2-256", i == 5 ? "SHA3-256" : NULL,
                               i == 3 ? (const unsigned char *)"labem" : LABEL, 5);
        memcpy(out, canary, sizeof out);
        ERR_clear_error();
        int r = c ? EVP_PKEY_decrypt(c, out, &q, bad, bl) : -9;
        unsigned long err = ERR_peek_error();
        if (i == 0) CHECK(r == 1 && q == sizeof MSG && memcmp(out, MSG, q) == 0, "decrypt: %s", what[i]);
        else {
            if (i == 1) err0 = err;
            CHECK(r == 0 && err == err0 && q == sizeof out && memcmp(out, canary, sizeof out) == 0,
                  "refused: decryption with %s: result 0, the same error, nothing written", what[i]);
        }
        EVP_PKEY_CTX_free(c);
    }
    BN_free(bn);
    EVP_PKEY_free(other);

    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_pkey(G, gpub, NULL);
    CHECK(c && EVP_PKEY_decrypt_init(c) != 1 && EVP_PKEY_encrypt_init(c) == 1, "refused: decryption with a public key");
    CHECK(c && EVP_PKEY_encapsulate_init(c, NULL) != 1, "refused: key encapsulation");
    EVP_PKEY_CTX_free(c);
    static const struct { const char *type; int bits; unsigned long e; const char *what; } keys[] = {
        {"RSA", 2048, 65537, "2048 bits (control)"}, {"RSA", 1024, 65537, "1024 bits"}, {"RSA", 2560, 65537, "2560 bits, which CAVP did not test"},
        {"RSA", 2048, 3, "e = 3"}, {"RSA", 2048, 65539, "e = 65539, which CAVP did not test"}, {"RSA-PSS", 2048, 65537, "an RSA-PSS key"}};
    for (int i = 0; i < 6; i++) {
        EVP_PKEY *k = gen(D, keys[i].type, keys[i].bits, keys[i].e), *p = pub_in(G, k), *s = priv_in(G, k);
        size_t r = p ? enc(G, p, "SHA2-256", NULL, NULL, 0, MSG, sizeof MSG, out) : 0;
        size_t m = i < 5 ? enc(D, k, "SHA2-256", NULL, NULL, 0, MSG, sizeof MSG, ct) : 256;
        int dr = dec_is(G, s, "SHA2-256", NULL, NULL, 0, ct, m, MSG, sizeof MSG);
        if (i == 0) CHECK(r == 256 && dr, "encrypt and decrypt: %s", keys[i].what);
        else CHECK(k && m && !r && !dr, "refused: encryption and decryption with %s", keys[i].what);
        EVP_PKEY_free(k); EVP_PKEY_free(p); EVP_PKEY_free(s);
    }
    EVP_PKEY_free(g); EVP_PKEY_free(gpub);
}

static X509 *self_signed(EVP_PKEY *key) {
    X509 *x = X509_new_ex(D, NULL);
    X509_set_version(x, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(x), 1);
    X509_gmtime_adj(X509_getm_notBefore(x), -3600);
    X509_gmtime_adj(X509_getm_notAfter(x), 86400);
    X509_set_pubkey(x, key);
    X509_NAME *nm = X509_NAME_new();
    X509_NAME_add_entry_by_txt(nm, "CN", MBSTRING_ASC, (const unsigned char *)"gofips-rsa", -1, -1, 0);
    X509_set_subject_name(x, nm);
    X509_set_issuer_name(x, nm);
    X509_NAME_free(nm);
    if (!X509_sign(x, key, EVP_sha256())) { X509_free(x); return NULL; }
    return x;
}

/* 1 completed, 0 failed, -1 not set up; *cke is set if the client got as far
 * as the server's certificate */
static int kx_rsa(OSSL_LIB_CTX *CL, OSSL_LIB_CTX *SV, EVP_PKEY *key, X509 *cert, const char *suite, int *cke) {
    SSL_CTX *sc = SSL_CTX_new_ex(SV, NULL, TLS_server_method()), *cc = SSL_CTX_new_ex(CL, NULL, TLS_client_method());
    EVP_PKEY *k = priv_in(SV, key);
    unsigned char *der = NULL;
    int n = i2d_X509(cert, &der), r = -1;
    *cke = 0;
    if (sc && cc && k && SSL_CTX_set_max_proto_version(sc, TLS1_2_VERSION) && SSL_CTX_set_max_proto_version(cc, TLS1_2_VERSION)
        && SSL_CTX_set_cipher_list(sc, suite) == 1 && SSL_CTX_set_cipher_list(cc, suite) == 1
        && SSL_CTX_use_certificate_ASN1(sc, n, der) == 1 && SSL_CTX_use_PrivateKey(sc, k) == 1) {
        SSL *s = SSL_new(sc), *c = SSL_new(cc);
        BIO *b1, *b2;
        BIO_new_bio_pair(&b1, 1 << 16, &b2, 1 << 16);
        SSL_set_bio(c, b1, b1);
        SSL_set_bio(s, b2, b2);
        SSL_set_connect_state(c);
        SSL_set_accept_state(s);
        for (int i = 0; i < 10; i++) { SSL_do_handshake(c); SSL_do_handshake(s); }
        r = SSL_is_init_finished(c) && SSL_is_init_finished(s);
        X509 *peer = SSL_get1_peer_certificate(c);
        *cke = peer != NULL;
        X509_free(peer);
        SSL_free(s); SSL_free(c);
    }
    OPENSSL_free(der);
    EVP_PKEY_free(k);
    SSL_CTX_free(sc); SSL_CTX_free(cc);
    return r;
}

static void case_tls(EVP_PKEY *d) {
    X509 *x = self_signed(d);
    int cke;
    const char *rsa = "AES128-GCM-SHA256:AES256-GCM-SHA384", *ecdhe = "ECDHE-RSA-AES128-GCM-SHA256";
    CHECK(kx_rsa(D, D, d, x, rsa, &cke) == 1, "tls1.2: RSA key exchange between default ends (control)");
    CHECK(kx_rsa(D, G, d, x, ecdhe, &cke) == 1 && kx_rsa(G, D, d, x, ecdhe, &cke) == 1, "tls1.2: ECDHE with gofips on either end (control)");
    CHECK(kx_rsa(D, G, d, x, rsa, &cke) == 0, "refused: tls1.2 RSA key exchange, gofips server");
    CHECK(kx_rsa(G, D, d, x, rsa, &cke) == 0 && cke, "refused: tls1.2 RSA key exchange, gofips client, once it has the server's key");
    X509_free(x);
}

int main(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "usage: %s <dir containing gofips.so>\n", argv[0]); return 2; }
    D = OSSL_LIB_CTX_new();
    G = OSSL_LIB_CTX_new();
    if (!OSSL_PROVIDER_load(D, "default")) { printf("default provider failed to load\n"); return 2; }
    OSSL_PROVIDER_set_default_search_path(G, argv[1]);
    GP = OSSL_PROVIDER_load(G, "gofips");
    if (!GP || !OSSL_PROVIDER_load(G, "base")) { printf("gofips/base provider failed to load\n"); return 2; }
    EVP_PKEY *d = gen(D, "RSA", 2048, 0);
    case_keygen();
    case_oaep(d);
    case_ctx(d);
    case_refused(d);
    case_tls(d);
    EVP_PKEY_free(d);
    if (fails) printf("RSAOAEP: %d FAILURES (%d checks)\n", fails, checks);
    else printf("RSAOAEP: ALL PASS (%d checks)\n", checks);
    return fails ? 1 : 0;
}

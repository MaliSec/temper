/* rsa_sign.c: RSA signing with imported private keys through gofips,
 * checked against NIST vectors and the default provider.
 *
 *   kat      NIST CAVP PKCS#1 v1.5 SigGen vectors (rsa_siggen_kat.h).
 *   cross    2048/3072/4096 bits, SHA-256/384/512: gofips PKCS#1 v1.5
 *            signatures equal the default provider's; PSS signatures from
 *            either verify in the other.
 *   keys     PEM PKCS#1 and PKCS#8 import, export, check, dup, match.
 *   refused  keys and parameters outside the module's approved conditions
 *            or CAVP's tested sizes, inconsistent keys, and every other RSA private-key operation.
 *   x509     certificates, requests and CRLs signed in gofips with RSA and EC
 *            keys verify in the default provider.
 *   tls      TLS 1.3 and 1.2 with RSA and RSA-PSS certificates in gofips, as
 *            server and as client, each signature algorithm.
 *
 * Build:  cc -o rsa_sign rsa_sign.c $(pkg-config --cflags --libs openssl)
 * Run:    GODEBUG=fips140=on ./rsa_sign <dir containing gofips.so>
 */
#define OPENSSL_SUPPRESS_DEPRECATED
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>
#include <openssl/pem.h>
#include <openssl/provider.h>
#include <openssl/rsa.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include "rsa_siggen_kat.h"

static OSSL_LIB_CTX *D, *G;
static OSSL_PROVIDER *GP;
static int fails, checks;

#define CHECK(cond, ...) do { checks++; \
    if (cond) { printf("PASS: "); } else { printf("FAIL: "); fails++; } \
    printf(__VA_ARGS__); printf("\n"); ERR_clear_error(); } while (0)

#define PK1 RSA_PKCS1_PADDING
#define PSS RSA_PKCS1_PSS_PADDING
#define SDIG RSA_PSS_SALTLEN_DIGEST

static const unsigned char MSG[] = "handshake transcript, signed in the Go module";
static const char *MDS[] = {"SHA2-256", "SHA2-384", "SHA2-512"};

static long gofips_rsa_ops(void) {
    char *json = NULL;
    OSSL_PARAM p[2] = {OSSL_PARAM_construct_utf8_ptr("temperfips-ops", &json, 0), OSSL_PARAM_construct_end()};
    if (!OSSL_PROVIDER_get_params(GP, p) || json == NULL) return -1;
    const char *c = strstr(json, "\"rsa\":");
    return c ? atol(c + 6) : -1;
}

static EVP_PKEY *priv_in(OSSL_LIB_CTX *L, EVP_PKEY *k) {
    unsigned char *der = NULL;
    int n = i2d_PrivateKey(k, &der);
    const unsigned char *p = der;
    EVP_PKEY *r = n > 0 ? d2i_AutoPrivateKey_ex(NULL, &p, n, L, NULL) : NULL;
    OPENSSL_free(der);
    return r;
}

static EVP_PKEY *pub_in(OSSL_LIB_CTX *L, EVP_PKEY *k) {
    unsigned char *der = NULL;
    int n = i2d_PUBKEY(k, &der);
    const unsigned char *p = der;
    EVP_PKEY *r = n > 0 ? d2i_PUBKEY_ex(NULL, &p, n, L, NULL) : NULL;
    OPENSSL_free(der);
    return r;
}

/* a default-provider key; e 0 means 65537, primes 0 means 2 */
static EVP_PKEY *gen(const char *type, int bits, unsigned long e, int primes, const EVP_MD *restrict_md) {
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(D, type, NULL);
    EVP_PKEY *k = NULL;
    BIGNUM *be = BN_new();
    BN_set_word(be, e ? e : 65537);
    if (c && EVP_PKEY_keygen_init(c) == 1 && EVP_PKEY_CTX_set_rsa_keygen_bits(c, bits) == 1
        && EVP_PKEY_CTX_set1_rsa_keygen_pubexp(c, be) == 1
        && (!primes || EVP_PKEY_CTX_set_rsa_keygen_primes(c, primes) == 1)
        && (!restrict_md || EVP_PKEY_CTX_set_rsa_pss_keygen_md(c, restrict_md) == 1))
        EVP_PKEY_keygen(c, &k);
    BN_free(be);
    EVP_PKEY_CTX_free(c);
    return k;
}

enum { ONESHOT, STREAM };

/* pad 0 keeps the key type's default, salt 99 the default salt; 0 on refusal */
static size_t sign_msg(OSSL_LIB_CTX *L, EVP_PKEY *k, const char *md, int pad, int salt, int how,
                       const unsigned char *msg, size_t mlen, unsigned char *sig, size_t cap) {
    EVP_MD_CTX *m = EVP_MD_CTX_new();
    EVP_PKEY_CTX *pc = NULL;
    size_t n = cap, q = 0;
    int ok = k && EVP_DigestSignInit_ex(m, &pc, md, L, NULL, k, NULL) == 1
             && (!pad || EVP_PKEY_CTX_set_rsa_padding(pc, pad) == 1)
             && (salt == 99 || EVP_PKEY_CTX_set_rsa_pss_saltlen(pc, salt) == 1);
    if (ok && how == ONESHOT) ok = EVP_DigestSign(m, sig, &n, msg, mlen) == 1;
    if (ok && how == STREAM)
        ok = EVP_DigestSignUpdate(m, msg, 7) == 1 && EVP_DigestSignUpdate(m, msg + 7, mlen - 7) == 1
             && EVP_DigestSignFinal(m, NULL, &q) == 1 && q == (size_t)EVP_PKEY_get_size(k)
             && EVP_DigestSignFinal(m, sig, &n) == 1;
    EVP_MD_CTX_free(m);
    return ok ? n : 0;
}

static size_t sign(OSSL_LIB_CTX *L, EVP_PKEY *k, const char *md, int pad, int salt, int how, unsigned char *sig) {
    return sign_msg(L, k, md, pad, salt, how, MSG, sizeof MSG, sig, 1024);
}

static int verify(OSSL_LIB_CTX *L, EVP_PKEY *k, const char *md, int pad, int salt, const unsigned char *sig, size_t n) {
    EVP_MD_CTX *m = EVP_MD_CTX_new();
    EVP_PKEY_CTX *pc = NULL;
    int ok = n && k && EVP_DigestVerifyInit_ex(m, &pc, md, L, NULL, k, NULL) == 1
             && EVP_PKEY_CTX_set_rsa_padding(pc, pad) == 1
             && (salt == 99 || EVP_PKEY_CTX_set_rsa_pss_saltlen(pc, salt) == 1)
             && EVP_DigestVerify(m, sig, n, MSG, sizeof MSG) == 1;
    EVP_MD_CTX_free(m);
    return ok;
}

/* EVP_PKEY_sign over a digest; md NULL leaves it unset */
static size_t sign_hash(EVP_PKEY *k, const char *md, int pad, const char *mgf1, const unsigned char *h, size_t hl,
                        unsigned char *sig) {
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_pkey(G, k, NULL);
    EVP_MD *m = md ? EVP_MD_fetch(G, md, NULL) : NULL;
    size_t n = 1024;
    int ok = c && EVP_PKEY_sign_init(c) == 1 && EVP_PKEY_CTX_set_rsa_padding(c, pad) == 1
             && (!md || EVP_PKEY_CTX_set_signature_md(c, m) == 1)
             && (!mgf1 || EVP_PKEY_CTX_set_rsa_mgf1_md_name(c, mgf1, NULL) == 1)
             && EVP_PKEY_sign(c, sig, &n, h, hl) == 1;
    EVP_MD_free(m);
    EVP_PKEY_CTX_free(c);
    return ok ? n : 0;
}

/* private-key values, in the order below */
enum { N_, E_, D_, P_, Q_, DP, DQ, QI, NV };
static const char *NAMES[NV] = {OSSL_PKEY_PARAM_RSA_N, OSSL_PKEY_PARAM_RSA_E, OSSL_PKEY_PARAM_RSA_D,
    OSSL_PKEY_PARAM_RSA_FACTOR1, OSSL_PKEY_PARAM_RSA_FACTOR2, OSSL_PKEY_PARAM_RSA_EXPONENT1,
    OSSL_PKEY_PARAM_RSA_EXPONENT2, OSSL_PKEY_PARAM_RSA_COEFFICIENT1};

static EVP_PKEY *from_bns(const char *type, BIGNUM *v[NV]) {
    OSSL_PARAM_BLD *b = OSSL_PARAM_BLD_new();
    EVP_PKEY *k = NULL;
    for (int i = 0; i < NV; i++) if (v[i]) OSSL_PARAM_BLD_push_BN(b, NAMES[i], v[i]);
    OSSL_PARAM *p = OSSL_PARAM_BLD_to_param(b);
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(G, type, NULL);
    if (!c || EVP_PKEY_fromdata_init(c) != 1 || EVP_PKEY_fromdata(c, &k, EVP_PKEY_KEYPAIR, p) != 1) k = NULL;
    EVP_PKEY_CTX_free(c);
    OSSL_PARAM_free(p);
    OSSL_PARAM_BLD_free(b);
    return k;
}

static void free_bns(BIGNUM *v[NV]) { for (int i = 0; i < NV; i++) { BN_free(v[i]); v[i] = NULL; } }

static void case_kat(void) {
    EVP_PKEY *k[2];
    unsigned char sig[1024];
    for (int i = 0; i < 2; i++) {
        BIGNUM *v[NV] = {0};
        const char *hex[] = {KAT_KEYS[i].n, KAT_KEYS[i].e, KAT_KEYS[i].d, KAT_KEYS[i].p, KAT_KEYS[i].q};
        for (int j = 0; j < 5; j++) BN_hex2bn(&v[j], hex[j]);
        k[i] = from_bns("RSA", v);
        CHECK(k[i] && EVP_PKEY_get_bits(k[i]) == KAT_KEYS[i].bits,
              "kat: the NIST %d-bit key imports from n, e, d, p, q", KAT_KEYS[i].bits);
        free_bns(v);
    }
    for (size_t i = 0; i < sizeof KAT_SIGS / sizeof KAT_SIGS[0]; i++) {
        long ml = 0, sl = 0;
        unsigned char *m = OPENSSL_hexstr2buf(KAT_SIGS[i].msg, &ml), *s = OPENSSL_hexstr2buf(KAT_SIGS[i].sig, &sl);
        for (int how = ONESHOT; how <= STREAM; how++) {
            size_t n = sign_msg(G, k[KAT_SIGS[i].key], KAT_SIGS[i].md, PK1, 99, how, m, (size_t)ml, sig, sizeof sig);
            CHECK(n == (size_t)sl && memcmp(sig, s, n) == 0, "kat: PKCS#1 v1.5 %d-bit %s signature equals NIST's (%s)",
                  KAT_KEYS[KAT_SIGS[i].key].bits, KAT_SIGS[i].md, how == ONESHOT ? "one-shot" : "streaming");
        }
        OPENSSL_free(m);
        OPENSSL_free(s);
    }
    EVP_PKEY_free(k[0]);
    EVP_PKEY_free(k[1]);
}

static void case_cross(void) {
    static const int sizes[] = {2048, 3072, 4096};
    unsigned char a[1024], b[1024], h[64];
    unsigned int hl;
    long ops0 = gofips_rsa_ops();
    for (int s = 0; s < 3; s++) {
        EVP_PKEY *d = gen("RSA", sizes[s], 0, 0, NULL), *g = priv_in(G, d), *gpub = pub_in(G, d);
        CHECK(g && EVP_PKEY_get0_provider(g) == GP, "cross %d: the private key is held by gofips", sizes[s]);
        for (int i = 0; i < 3; i++) {
            const char *md = MDS[i];
            size_t na = sign(G, g, md, PK1, 99, ONESHOT, a), nb = sign(D, d, md, PK1, 99, ONESHOT, b);
            CHECK(na && na == nb && memcmp(a, b, na) == 0, "cross %d %s PKCS#1 v1.5: equals the default provider's signature",
                  sizes[s], md);
            na = sign(G, g, md, PK1, 99, STREAM, a);
            CHECK(na == nb && memcmp(a, b, nb) == 0 && verify(D, d, md, PK1, 99, a, na) && verify(G, gpub, md, PK1, 99, b, nb),
                  "cross %d %s PKCS#1 v1.5: streaming, and each verifies the other's", sizes[s], md);
            EVP_Q_digest(D, md, NULL, MSG, sizeof MSG, h, NULL);
            hl = (unsigned)EVP_MD_get_size(i == 0 ? EVP_sha256() : i == 1 ? EVP_sha384() : EVP_sha512());
            na = sign_hash(g, md, PK1, NULL, h, hl, a);
            CHECK(na == nb && memcmp(a, b, nb) == 0, "cross %d %s PKCS#1 v1.5: EVP_PKEY_sign over the digest", sizes[s], md);
            na = sign(G, g, md, PSS, 99, ONESHOT, a);
            size_t na2 = sign(G, g, md, PSS, SDIG, STREAM, b);
            CHECK(na && na2 && verify(D, d, md, PSS, SDIG, a, na) && verify(D, d, md, PSS, SDIG, b, na2) && memcmp(a, b, na) != 0,
                  "cross %d %s PSS: gofips signatures verify in the default provider, salt = digest length by default",
                  sizes[s], md);
            na = sign_hash(g, md, PSS, md, h, hl, a);
            nb = sign(D, d, md, PSS, SDIG, ONESHOT, b);
            CHECK(verify(D, d, md, PSS, SDIG, a, na) && verify(G, gpub, md, PSS, SDIG, b, nb),
                  "cross %d %s PSS: EVP_PKEY_sign over the digest, and a default signature verifies in gofips", sizes[s], md);
        }
        EVP_PKEY_free(d); EVP_PKEY_free(g); EVP_PKEY_free(gpub);
    }
    EVP_PKEY *d = gen("RSA", 2048, 0, 0, NULL), *g = priv_in(G, d);
    size_t n = sign(G, g, "SHA2-256", PSS, RSA_PSS_SALTLEN_AUTO, ONESHOT, a);
    CHECK(verify(D, d, "SHA2-256", PSS, 32, a, n), "cross: PSS salt length auto signs with a 32-byte salt for SHA-256");
    n = sign(G, g, "SHA2-256", PSS, 32, STREAM, a);
    CHECK(verify(D, d, "SHA2-256", PSS, 32, a, n), "cross: PSS with an explicit 32-byte salt for SHA-256");
    EVP_PKEY *gpub = pub_in(G, d);
    n = sign(D, d, "SHA2-256", PSS, 20, ONESHOT, a);
    CHECK(verify(G, gpub, "SHA2-256", PSS, 20, a, n), "cross: a default signature with a 20-byte salt verifies in gofips");
    EVP_PKEY_free(d); EVP_PKEY_free(g); EVP_PKEY_free(gpub);
    d = gen("RSA", 2560, 0, 0, NULL), gpub = pub_in(G, d);
    n = sign(D, d, "SHA2-256", PK1, 99, ONESHOT, a);
    CHECK(verify(G, gpub, "SHA2-256", PK1, 99, a, n), "cross: a default signature by a 2560-bit key verifies in gofips");
    EVP_PKEY_free(d); EVP_PKEY_free(gpub);

    d = gen("RSA-PSS", 2048, 0, 0, NULL), g = priv_in(G, d);
    n = sign(G, g, "SHA2-384", 0, 99, ONESHOT, a);
    CHECK(g && EVP_PKEY_get0_provider(g) == GP && verify(D, d, "SHA2-384", PSS, SDIG, a, n),
          "cross: an RSA-PSS key imports and signs with PSS");
    CHECK(g && !sign(G, g, "SHA2-256", PK1, 99, ONESHOT, a), "cross: an RSA-PSS key refuses PKCS#1 v1.5 signing");
    EVP_PKEY_free(d); EVP_PKEY_free(g);
    CHECK(gofips_rsa_ops() - ops0 >= 60, "cross: the operations ran in the Go module (%ld counted)", gofips_rsa_ops() - ops0);
}

static void case_keys(void) {
    unsigned char a[1024];
    EVP_PKEY *d = gen("RSA", 2048, 0, 0, NULL), *other = gen("RSA", 2048, 0, 0, NULL);
    EVP_PKEY *gother = priv_in(G, other), *gpub = pub_in(G, d), *g = NULL;
    for (int i = 0; i < 2; i++) {
        BIO *b = BIO_new(BIO_s_mem());
        if (i == 0) PEM_write_bio_PrivateKey_traditional(b, d, NULL, NULL, 0, NULL, NULL);
        else PEM_write_bio_PKCS8PrivateKey(b, d, NULL, NULL, 0, NULL, NULL);
        EVP_PKEY_free(g);
        g = PEM_read_bio_PrivateKey_ex(b, NULL, NULL, NULL, G, NULL);
        CHECK(g && EVP_PKEY_get0_provider(g) == GP && verify(D, d, "SHA2-256", PK1, 99, a, sign(G, g, "SHA2-256", PK1, 99, ONESHOT, a)),
              "keys: a PEM %s key loads into gofips and signs", i == 0 ? "PKCS#1" : "PKCS#8");
        BIO_free(b);
    }
    if (!g || EVP_PKEY_get0_provider(g) != GP) return;
    BIO *b = BIO_new(BIO_s_mem());
    int w = PEM_write_bio_PKCS8PrivateKey(b, g, NULL, NULL, 0, NULL, NULL);
    EVP_PKEY *back = w == 1 ? PEM_read_bio_PrivateKey_ex(b, NULL, NULL, NULL, D, NULL) : NULL;
    int same = back != NULL;
    for (int i = 0; i < NV && same; i++) {
        BIGNUM *x = NULL, *y = NULL;
        same = EVP_PKEY_get_bn_param(d, NAMES[i], &x) && EVP_PKEY_get_bn_param(back, NAMES[i], &y) && BN_cmp(x, y) == 0;
        BN_free(x); BN_free(y);
    }
    CHECK(same, "keys: written out as PEM by gofips, all eight values are unchanged");
    BIO_free(b);
    EVP_PKEY_free(back);
    b = NULL;
    back = NULL;

    int got = 1, leaked = 0;
    for (int i = 0; i < NV; i++) {
        BIGNUM *x = NULL, *y = NULL, *z = NULL;
        got = got && EVP_PKEY_get_bn_param(d, NAMES[i], &x) && EVP_PKEY_get_bn_param(g, NAMES[i], &y) && BN_cmp(x, y) == 0;
        leaked |= i >= D_ && EVP_PKEY_get_bn_param(gpub, NAMES[i], &z);
        BN_free(x); BN_free(y); BN_free(z);
    }
    CHECK(got && !leaked, "keys: EVP_PKEY_get_bn_param reads all eight values, and none of the private ones from a public key");

    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_pkey(G, g, NULL), *cp = EVP_PKEY_CTX_new_from_pkey(G, gpub, NULL);
    CHECK(EVP_PKEY_check(c) == 1 && EVP_PKEY_private_check(c) == 1 && EVP_PKEY_pairwise_check(c) == 1,
          "keys: EVP_PKEY_check, private_check and pairwise_check pass");
    CHECK(EVP_PKEY_private_check(cp) != 1 && EVP_PKEY_public_check(cp) == 1, "keys: private_check fails on a public key");
    EVP_PKEY_CTX_free(c); EVP_PKEY_CTX_free(cp);
    CHECK(EVP_PKEY_eq(g, gpub) == 1 && EVP_PKEY_eq(g, gother) != 1, "keys: a private key matches its public key and no other");

    EVP_PKEY *dup = EVP_PKEY_dup(g);
    EVP_PKEY_free(g);
    CHECK(dup && verify(D, d, "SHA2-256", PSS, SDIG, a, sign(G, dup, "SHA2-256", PSS, SDIG, ONESHOT, a))
          && PEM_write_bio_PrivateKey(b = BIO_new(BIO_s_mem()), dup, NULL, NULL, 0, NULL, NULL) == 1
          && (back = PEM_read_bio_PrivateKey_ex(b, NULL, NULL, NULL, D, NULL)) != NULL && EVP_PKEY_eq(back, d) == 1,
          "keys: a duplicate signs and exports after the original is freed");
    BIO_free(b);
    EVP_PKEY_free(back); EVP_PKEY_free(dup);
    EVP_PKEY_free(d); EVP_PKEY_free(other); EVP_PKEY_free(gother); EVP_PKEY_free(gpub);
}

/* a key gofips must not take: DER import may leave a libcrypto legacy key,
 * on which signing must fail */
static void refuse_key(const char *what, EVP_PKEY *k) {
    unsigned char a[1024];
    EVP_PKEY *g = k ? priv_in(G, k) : NULL;
    CHECK(k && (!g || EVP_PKEY_get0_provider(g) != GP) && !sign(G, g, "SHA2-256", PSS, SDIG, ONESHOT, a)
          && !sign(G, g, "SHA2-256", 0, 99, ONESHOT, a), "refused: %s", what);
    EVP_PKEY_free(g);
    EVP_PKEY_free(k);
}

/* low: near 2^(bits-1), so two of them give an odd-length product */
static BIGNUM *prime(int bits, int low) {
    BIGNUM *p = BN_new(), *r = BN_new(), *e = BN_new(), *m = BN_new();
    BN_CTX *c = BN_CTX_new_ex(D);
    BN_set_word(e, 65537);
    do { /* p - 1 coprime to e; generate_prime sets the top two bits */
        if (low) {
            BN_rand_ex(p, bits - 3, BN_RAND_TOP_ANY, BN_RAND_BOTTOM_ODD, 0, c);
            BN_set_bit(p, bits - 1);
            while (BN_check_prime(p, c, NULL) != 1) BN_add_word(p, 2);
        } else BN_generate_prime_ex2(p, bits, 0, NULL, NULL, NULL, c);
        BN_sub(m, p, BN_value_one());
        BN_gcd(r, m, e, c);
    } while (!BN_is_one(r));
    BN_free(r); BN_free(e); BN_free(m);
    BN_CTX_free(c);
    return p;
}

/* v from p and q with e = 65537, d mod (p-1)(q-1) */
static void derive(BIGNUM *v[NV]) {
    BN_CTX *c = BN_CTX_new_ex(D);
    BIGNUM *p1 = BN_dup(v[P_]), *q1 = BN_dup(v[Q_]), *phi = BN_new();
    BN_sub_word(p1, 1); BN_sub_word(q1, 1);
    BN_mul(phi, p1, q1, c);
    for (int i = 0; i < NV; i++) if (!v[i]) v[i] = BN_new();
    BN_set_word(v[E_], 65537);
    BN_mul(v[N_], v[P_], v[Q_], c);
    BN_mod_inverse(v[D_], v[E_], phi, c);
    BN_mod(v[DP], v[D_], p1, c);
    BN_mod(v[DQ], v[D_], q1, c);
    BN_mod_inverse(v[QI], v[Q_], v[P_], c);
    BN_free(p1); BN_free(q1); BN_free(phi);
    BN_CTX_free(c);
}

static void case_refused(void) {
    unsigned char a[1024], h[64] = {1}, big[1024];
    EVP_PKEY *d = gen("RSA", 2048, 0, 0, NULL), *g = priv_in(G, d), *gpub = pub_in(G, d);
    CHECK(sign(G, g, "SHA2-256", PK1, 99, ONESHOT, a) && sign(G, g, "SHA2-256", PSS, 32, ONESHOT, a),
          "refused: control, the key signs with PKCS#1 v1.5 and with a 32-byte PSS salt");
    CHECK(!sign(G, g, "SHA1", PK1, 99, ONESHOT, a) && !sign(G, g, "SHA1", PSS, SDIG, ONESHOT, a), "refused: SHA-1");
    CHECK(!sign(G, g, "SHA2-224", PK1, 99, ONESHOT, a) && !sign(G, g, "MD5", PK1, 99, ONESHOT, a)
          && !sign(G, g, "SHA3-256", PK1, 99, ONESHOT, a), "refused: SHA-224, MD5, SHA3-256");
    CHECK(!sign(G, g, "SHA2-256", PSS, 33, ONESHOT, a) && !sign(G, g, "SHA2-256", PSS, 33, STREAM, a)
          && !sign(G, g, "SHA2-512", PSS, 65, ONESHOT, a), "refused: a PSS salt longer than the hash");
    CHECK(!sign(G, g, "SHA2-256", PSS, 20, ONESHOT, a) && !sign(G, g, "SHA2-256", PSS, 31, STREAM, a)
          && !sign(G, g, "SHA2-512", PSS, 32, ONESHOT, a), "refused: signing with a PSS salt shorter than the hash");
    CHECK(!sign(G, g, "SHA2-256", PSS, RSA_PSS_SALTLEN_MAX, ONESHOT, a) && !sign(G, g, "SHA2-256", PSS, 0, ONESHOT, a),
          "refused: PSS salt length max, and 0");
    CHECK(sign_hash(g, "SHA2-256", PSS, "SHA2-256", h, 32, a) && !sign_hash(g, "SHA2-256", PSS, "SHA2-384", h, 32, a),
          "refused: an MGF1 digest other than the message digest");
    CHECK(!sign(G, g, "SHA2-256", RSA_NO_PADDING, 99, ONESHOT, a) && !sign(G, g, "SHA2-256", RSA_X931_PADDING, 99, ONESHOT, a),
          "refused: no padding, X9.31 padding");
    CHECK(sign_hash(g, "SHA2-256", PK1, NULL, h, 32, a) && !sign_hash(g, NULL, PK1, NULL, h, 32, a),
          "refused: EVP_PKEY_sign with no digest set");
    CHECK(!sign_hash(g, "SHA2-256", PK1, NULL, h, 31, a) && !sign_hash(g, "SHA2-256", PSS, NULL, h, 48, a),
          "refused: EVP_PKEY_sign over input that is not a digest's length");
    EVP_PKEY_CTX *sc = EVP_PKEY_CTX_new_from_pkey(G, g, NULL);
    size_t need = 0;
    CHECK(sc && EVP_PKEY_sign_init(sc) == 1 && EVP_PKEY_CTX_set_signature_md(sc, EVP_sha256()) == 1
          && EVP_PKEY_sign(sc, NULL, &need, NULL, 0) == 1 && need == 256
          && (need = sizeof a, EVP_PKEY_sign(sc, a, &need, NULL, 0) != 1),
          "refused: EVP_PKEY_sign without input, after a size query without input succeeds");
    EVP_PKEY_CTX_free(sc);
    memset(big, 0xAA, sizeof big);
    CHECK(!sign_msg(G, g, "SHA2-256", PK1, 99, ONESHOT, MSG, sizeof MSG, big, 255) && big[0] == 0xAA && big[254] == 0xAA,
          "refused: a short signature buffer, nothing written");
    CHECK(!sign(G, gpub, "SHA2-256", PK1, 99, ONESHOT, a), "refused: signing with a public key");

    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_pkey(G, g, NULL);
    CHECK(c && EVP_PKEY_decrypt_init(c) != 1, "refused: decryption with a private key gofips holds");
    CHECK(c && EVP_PKEY_encrypt_init(c) != 1, "refused: encryption");
    CHECK(c && EVP_PKEY_encapsulate_init(c, NULL) != 1 && EVP_PKEY_decapsulate_init(c, NULL) != 1, "refused: RSA key encapsulation");
    CHECK(c && EVP_PKEY_verify_recover_init(c) != 1, "refused: verify-recover");
    EVP_PKEY_CTX_free(c);
    EVP_PKEY *kg = EVP_PKEY_Q_keygen(G, NULL, "RSA", (size_t)2048);
    CHECK(kg == NULL, "refused: key generation");
    EVP_PKEY_free(kg);

    refuse_key("a 1024-bit private key", gen("RSA", 1024, 0, 0, NULL));
    refuse_key("a 2560-bit private key", gen("RSA", 2560, 0, 0, NULL));
    refuse_key("a private key with e = 3", gen("RSA", 2048, 3, 0, NULL));
    refuse_key("a multi-prime private key", gen("RSA", 2048, 0, 3, NULL));
    refuse_key("an RSA-PSS private key with restrictions", gen("RSA-PSS", 2048, 0, 0, EVP_sha256()));

    /* imports by value: v is a good key, changed one way at a time */
    BIGNUM *v[NV] = {0}, *t[NV];
    for (int i = 0; i < NV; i++) EVP_PKEY_get_bn_param(d, NAMES[i], &v[i]);
    EVP_PKEY *k = from_bns("RSA", v);
    CHECK(verify(D, d, "SHA2-256", PK1, 99, a, sign(G, k, "SHA2-256", PK1, 99, ONESHOT, a)), "import: all eight values (control)");
    EVP_PKEY_free(k);
    memcpy(t, v, sizeof t);
    t[DP] = t[DQ] = t[QI] = NULL;
    k = from_bns("RSA", t);
    CHECK(verify(D, d, "SHA2-256", PK1, 99, a, sign(G, k, "SHA2-256", PK1, 99, ONESHOT, a)), "import: without the CRT values, which the module derives");
    EVP_PKEY_free(k);
    t[DP] = v[DP];
    CHECK(from_bns("RSA", t) == NULL, "refused: only some of the CRT values");
    memcpy(t, v, sizeof t);
    t[P_] = t[Q_] = t[DP] = t[DQ] = t[QI] = NULL;
    CHECK(from_bns("RSA", t) == NULL, "refused: n, e and d without the primes");
    memcpy(t, v, sizeof t);
    t[D_] = NULL;
    CHECK(from_bns("RSA", t) == NULL, "refused: primes without d");
    static const char *what[NV] = {"n", "e", "d", "p", "q", "dP", "dQ", "qInv"};
    for (int i = 0; i < NV; i++) {
        memcpy(t, v, sizeof t);
        t[i] = BN_dup(v[i]);
        BN_add_word(t[i], 2);
        k = from_bns("RSA", t);
        CHECK(k == NULL, "refused: an inconsistent key (%s changed)", what[i]);
        EVP_PKEY_free(k);
        if (i >= D_) {
            BN_zero(t[i]);
            CHECK(from_bns("RSA", t) == NULL, "refused: an inconsistent key (%s zero)", what[i]);
        }
        BN_free(t[i]);
    }
    memcpy(t, v, sizeof t);
    t[P_] = v[Q_]; t[Q_] = v[P_];
    CHECK(from_bns("RSA", t) == NULL, "refused: p and q swapped but not their CRT values");
    free_bns(v);

    static const struct { int p, q, low, bits, ok; const char *what; } len[] = {
        {1024, 1024, 0, 2048, 1, "primes of 1024 and 1024 bits (control)"},
        {1040, 1008, 0, 2048, 0, "primes of 1040 and 1008 bits"},
        {1025, 1023, 0, 2048, 0, "primes of 1025 and 1023 bits"},
        {1025, 1025, 1, 2049, 0, "an odd-length modulus (2049 bits, primes of equal length)"},
        {1025, 1025, 0, 2050, 0, "a 2050-bit modulus, which CAVP did not test"}};
    for (int i = 0; i < 5; i++) {
        do {
            free_bns(v);
            v[P_] = prime(len[i].p, len[i].low);
            v[Q_] = prime(len[i].q, len[i].low);
            derive(v);
        } while (BN_num_bits(v[N_]) != len[i].bits);
        k = from_bns("RSA", v);
        CHECK(len[i].ok ? k && sign(G, k, "SHA2-256", PSS, 99, ONESHOT, a) : k == NULL, "%s: %s", len[i].ok ? "import" : "refused", len[i].what);
        EVP_PKEY_free(k);
    }
    /* a key set through libcrypto's RSA object, as Node imports a JWK */
    for (int weak = 0; weak <= 1; weak++) {
        EVP_PKEY *w = gen("RSA", weak ? 1024 : 2048, 0, 0, NULL);
        BIGNUM *x[NV] = {0};
        for (int i = 0; i < NV; i++) EVP_PKEY_get_bn_param(w, NAMES[i], &x[i]);
        RSA *r = RSA_new();
        EVP_PKEY *lk = EVP_PKEY_new();
        RSA_set0_key(r, x[N_], x[E_], x[D_]);
        RSA_set0_factors(r, x[P_], x[Q_]);
        RSA_set0_crt_params(r, x[DP], x[DQ], x[QI]);
        EVP_PKEY_assign_RSA(lk, r);
        long o = gofips_rsa_ops();
        size_t sn = sign(G, lk, "SHA2-256", PSS, SDIG, ONESHOT, a);
        if (weak) CHECK(!sn && !sign(G, lk, "SHA2-256", PK1, 99, ONESHOT, a), "refused: a 1024-bit key set through the RSA object");
        else CHECK(verify(D, w, "SHA2-256", PSS, SDIG, a, sn) && gofips_rsa_ops() == o + 1, "import: a key set through the RSA object signs in the Go module");
        EVP_PKEY_free(lk);
        EVP_PKEY_free(w);
    }

    /* a composite "prime": the CRT values are consistent, the key is not */
    BIGNUM *f1 = prime(512, 0), *f2 = prime(512, 0);
    BN_CTX *bc = BN_CTX_new_ex(D);
    for (int i = P_; i <= Q_; i++) {
        BN_free(v[P_]); BN_free(v[Q_]);
        v[P_] = prime(1024, 0); v[Q_] = prime(1024, 0);
        do {
            BN_free(f1);
            f1 = prime(512, 0);
            BN_mul(v[i], f1, f2, bc);
        } while (BN_mod_word(v[i], 65537) == 1);
        derive(v);
        k = from_bns("RSA", v);
        c = k ? EVP_PKEY_CTX_new_from_pkey(G, k, NULL) : NULL;
        CHECK(!k || (!sign(G, k, "SHA2-256", PK1, 99, ONESHOT, a) && EVP_PKEY_check(c) != 1),
              "refused: a composite %c (%s)", i == P_ ? 'p' : 'q', k ? "imports, but no signature and no check passes" : "at import");
        EVP_PKEY_CTX_free(c);
        EVP_PKEY_free(k);
    }
    BN_free(f1); BN_free(f2);
    BN_CTX_free(bc);
    free_bns(v);
    EVP_PKEY_free(d); EVP_PKEY_free(g); EVP_PKEY_free(gpub);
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

/* what 0: certificate, 1: request, 2: CRL; signed by g in gofips, verified
 * with d in the default provider. */
static int x509_signed(int what, EVP_PKEY *g, EVP_PKEY *d, const char *md, int pad, int salt, int verify_g) {
    X509 *x = X509_new_ex(G, NULL);
    X509_REQ *r = X509_REQ_new_ex(G, NULL);
    X509_CRL *l = X509_CRL_new_ex(G, NULL);
    X509_NAME *nm = X509_NAME_new();
    ASN1_TIME *t = X509_gmtime_adj(NULL, 0);
    EVP_MD_CTX *m = EVP_MD_CTX_new();
    EVP_PKEY_CTX *pc = NULL;
    unsigned char *der = NULL;
    int n = 0, ok;
    X509_NAME_add_entry_by_txt(nm, "CN", MBSTRING_ASC, (const unsigned char *)"gofips-x509", -1, -1, 0);
    X509_set_version(x, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(x), 1);
    X509_set1_notBefore(x, t); X509_set1_notAfter(x, t);
    X509_CRL_set_version(l, 1);
    X509_CRL_set1_lastUpdate(l, t); X509_CRL_set1_nextUpdate(l, t);
    ok = X509_set_subject_name(x, nm) && X509_set_issuer_name(x, nm) && X509_set_pubkey(x, g)
         && X509_REQ_set_subject_name(r, nm) && X509_REQ_set_pubkey(r, g) && X509_CRL_set_issuer_name(l, nm)
         && EVP_DigestSignInit_ex(m, &pc, md, G, NULL, g, NULL) == 1
         && (!pad || EVP_PKEY_CTX_set_rsa_padding(pc, pad) == 1)
         && (salt == 99 || EVP_PKEY_CTX_set_rsa_pss_saltlen(pc, salt) == 1)
         && (what == 0 ? X509_sign_ctx(x, m) : what == 1 ? X509_REQ_sign_ctx(r, m) : X509_CRL_sign_ctx(l, m)) > 0;
    if (ok) n = what == 0 ? i2d_X509(x, &der) : what == 1 ? i2d_X509_REQ(r, &der) : i2d_X509_CRL(l, &der);
    const unsigned char *p = der;
    for (int in_g = 0; ok && in_g <= verify_g; in_g++) {
        EVP_PKEY *k = in_g ? g : d;
        X509 *x2 = X509_new_ex(in_g ? G : D, NULL);
        X509_REQ *r2 = X509_REQ_new_ex(in_g ? G : D, NULL);
        X509_CRL *l2 = X509_CRL_new_ex(in_g ? G : D, NULL);
        p = der;
        ok = what == 0 ? d2i_X509(&x2, &p, n) && X509_verify(x2, k) == 1
             : what == 1 ? d2i_X509_REQ(&r2, &p, n) && X509_REQ_verify_ex(r2, k, in_g ? G : D, NULL) == 1
                         : d2i_X509_CRL(&l2, &p, n) && X509_CRL_verify(l2, k) == 1;
        X509_free(x2); X509_REQ_free(r2); X509_CRL_free(l2);
    }
    OPENSSL_free(der);
    EVP_MD_CTX_free(m);
    ASN1_TIME_free(t);
    X509_NAME_free(nm);
    X509_free(x); X509_REQ_free(r); X509_CRL_free(l);
    return ok;
}

/* the AlgorithmIdentifier of a context set up to sign or verify, md NULL for
 * EVP_PKEY_sign_init with no digest; 0 on refusal */
static size_t alg_id_for(int sign, OSSL_LIB_CTX *L, EVP_PKEY *k, const char *md, int pad, int salt, unsigned char *out, size_t cap) {
    EVP_MD_CTX *m = EVP_MD_CTX_new();
    EVP_PKEY_CTX *pc = NULL;
    OSSL_PARAM p[2] = {OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_ALGORITHM_ID, out, cap), OSSL_PARAM_construct_end()};
    EVP_PKEY_CTX *own = md ? NULL : EVP_PKEY_CTX_new_from_pkey(L, k, NULL);
    int ok = !k ? 0 : own ? EVP_PKEY_sign_init(pc = own) == 1
             : (sign ? EVP_DigestSignInit_ex : EVP_DigestVerifyInit_ex)(m, &pc, md, L, NULL, k, NULL) == 1;
    ok = ok && (!pad || EVP_PKEY_CTX_set_rsa_padding(pc, pad) == 1)
         && (salt == 99 || EVP_PKEY_CTX_set_rsa_pss_saltlen(pc, salt) == 1)
         && EVP_PKEY_CTX_get_params(pc, p) == 1;
    EVP_PKEY_CTX_free(own);
    EVP_MD_CTX_free(m);
    return ok ? p[0].return_size : 0;
}

static size_t alg_id(OSSL_LIB_CTX *L, EVP_PKEY *k, const char *md, int pad, int salt, unsigned char *out, size_t cap) {
    return alg_id_for(1, L, k, md, pad, salt, out, cap);
}

static void case_x509(void) {
    static const char *objs[] = {"certificate", "request", "CRL"};
    EVP_PKEY *d[4] = {gen("RSA", 2048, 0, 0, NULL), gen("RSA-PSS", 2048, 0, 0, NULL),
                      EVP_PKEY_Q_keygen(D, NULL, "EC", "P-256"), EVP_PKEY_Q_keygen(D, NULL, "EC", "P-384")}, *g[4];
    static const struct { int key, pad, salt; const char *what; } c[] = {
        {0, PK1, 99, "RSA PKCS#1 v1.5"}, {0, PSS, 99, "RSA PSS"}, {1, 0, 99, "RSA-PSS key"},
        {2, 0, 99, "ECDSA P-256"}, {3, 0, 99, "ECDSA P-384"}};
    unsigned char a[256], b[256];
    for (int i = 0; i < 4; i++) g[i] = priv_in(G, d[i]);
    for (int i = 0; i < 5; i++) for (int h = 0; h < 3; h++) {
        EVP_PKEY *gk = g[c[i].key], *dk = d[c[i].key];
        long o = gofips_rsa_ops();
        for (int w = 0; w < 3; w++)
            CHECK(gk && EVP_PKEY_get0_provider(gk) == GP && x509_signed(w, gk, dk, MDS[h], c[i].pad, c[i].salt, 1),
                  "x509: %s, %s: a %s signed in gofips verifies in both providers", c[i].what, MDS[h], objs[w]);
        CHECK(c[i].key > 1 || gofips_rsa_ops() >= o + 3, "x509: %s, %s: signed in the Go module", c[i].what, MDS[h]);
        size_t na = alg_id(G, gk, MDS[h], c[i].pad, c[i].salt, a, sizeof a);
        size_t nb = alg_id(D, dk, MDS[h], c[i].pad, c[i].key < 2 && c[i].pad != PK1 ? SDIG : 99, b, sizeof b);
        CHECK(na && na == nb && memcmp(a, b, na) == 0, "x509: %s, %s: the default provider's algorithm identifier", c[i].what, MDS[h]);
        CHECK(!alg_id(G, gk, MDS[h], c[i].pad, c[i].salt, a, na - 1), "x509: %s, %s: a short identifier buffer is refused", c[i].what, MDS[h]);
    }
    CHECK(!x509_signed(0, g[0], d[0], "SHA1", PK1, 99, 0) && !x509_signed(0, g[2], d[2], "SHA1", 0, 99, 0)
          && !x509_signed(0, g[0], d[0], "SHA2-224", PK1, 99, 0), "refused: a certificate signed with SHA-1 or SHA-224");
    CHECK(!x509_signed(0, g[0], d[0], "SHA2-256", PSS, RSA_PSS_SALTLEN_MAX, 0) && !x509_signed(0, g[0], d[0], "SHA2-256", PSS, 20, 0)
          && !alg_id(G, g[0], "SHA2-256", PSS, 20, a, sizeof a), "refused: a certificate with a PSS salt that is not of the hash length");
    CHECK(!alg_id(G, g[1], "SHA2-256", PK1, 99, a, sizeof a), "refused: a PKCS#1 v1.5 identifier for an RSA-PSS key");
    CHECK(!alg_id(G, g[0], NULL, PSS, 32, a, sizeof a) && !alg_id(G, g[0], NULL, PK1, 99, a, sizeof a)
          && !alg_id(G, g[2], NULL, 0, 99, a, sizeof a), "refused: an identifier with no digest set");
    for (int salt = 20; salt <= 32; salt += 12) {
        size_t na = alg_id_for(0, G, g[0], "SHA2-256", PSS, salt, a, sizeof a), nb = alg_id_for(0, D, d[0], "SHA2-256", PSS, salt, b, sizeof b);
        CHECK(na && na == nb && memcmp(a, b, na) == 0, "x509: verifying with a %d-byte salt: the default provider's identifier", salt);
    }
    EVP_MD_CTX *m = EVP_MD_CTX_new();
    EVP_PKEY_CTX *pc = NULL;
    CHECK(EVP_DigestSignInit_ex(m, &pc, "SHA2-256", G, NULL, g[2], NULL) == 1 && EVP_PKEY_CTX_get_params(pc, NULL) == 1,
          "x509: an EC signature context accepts a NULL parameter query");
    EVP_MD_CTX_free(m);
    for (int i = 0; i < 4; i++) { EVP_PKEY_free(d[i]); EVP_PKEY_free(g[i]); }
}

/* The gofips end checks the CertificateVerify signature but not the chain:
 * OpenSSL 3.0 builds none under fips140=only (see rsa_p384.c). */
static int accept_chain(int ok, X509_STORE_CTX *c) { (void)ok; (void)c; return 1; }

static SSL_CTX *tls_ctx(OSSL_LIB_CTX *L, int server, int ver, const char *suite, EVP_PKEY *key, X509 *cert,
                        X509 *peer, const char *sigalgs) {
    SSL_CTX *c = SSL_CTX_new_ex(L, NULL, server ? TLS_server_method() : TLS_client_method());
    SSL_CTX_set_min_proto_version(c, ver);
    SSL_CTX_set_max_proto_version(c, ver);
    int ok = SSL_CTX_set1_groups_list(c, "secp256r1") == 1 && (!suite || SSL_CTX_set_cipher_list(c, suite) == 1)
             && (!sigalgs || SSL_CTX_set1_sigalgs_list(c, sigalgs) == 1);
    if (key) {
        EVP_PKEY *k = priv_in(L, key);
        unsigned char *der = NULL;
        int n = i2d_X509(cert, &der);
        ok = ok && SSL_CTX_use_certificate_ASN1(c, n, der) == 1 && k && SSL_CTX_use_PrivateKey(c, k) == 1
             && SSL_CTX_check_private_key(c) == 1;
        OPENSSL_free(der);
        EVP_PKEY_free(k);
    }
    if (peer) {
        X509_STORE_add_cert(SSL_CTX_get_cert_store(c), peer);
        SSL_CTX_set_verify(c, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, L == G ? accept_chain : NULL);
    }
    if (!ok) { SSL_CTX_free(c); return NULL; }
    return c;
}

/* One handshake and an echo. The signer (server, or client with a
 * certificate) holds key; ops is the gofips RSA count for the connection. */
static int handshake(OSSL_LIB_CTX *CL, OSSL_LIB_CTX *SV, int ver, const char *suite, EVP_PKEY *skey, X509 *scert,
                     EVP_PKEY *ckey, X509 *ccert, const char *sigalgs, int *ctx_ok, int *sigtype, long *ops) {
    long o0 = gofips_rsa_ops();
    /* A default server gets the list too: a system crypto policy may have
     * narrowed its own. */
    SSL_CTX *sc = tls_ctx(SV, 1, ver, suite, skey, scert, ccert, ckey || SV == D ? sigalgs : NULL);
    SSL_CTX *cc = tls_ctx(CL, 0, ver, suite, ckey, ccert, scert, ckey ? NULL : sigalgs);
    int ok = 0;
    *ctx_ok = sc && cc;
    if (sc && cc) {
        SSL *s = SSL_new(sc), *c = SSL_new(cc);
        BIO *b1, *b2;
        char buf[8] = "";
        BIO_new_bio_pair(&b1, 1 << 16, &b2, 1 << 16);
        SSL_set_bio(c, b1, b1);
        SSL_set_bio(s, b2, b2);
        SSL_set_connect_state(c);
        SSL_set_accept_state(s);
        for (int i = 0; i < 20 && !(SSL_is_init_finished(c) && SSL_is_init_finished(s)); i++) {
            SSL_do_handshake(c);
            SSL_do_handshake(s);
        }
        ok = SSL_is_init_finished(c) && SSL_is_init_finished(s) && SSL_write(c, "ping", 4) == 4
             && SSL_read(s, buf, sizeof buf) == 4 && SSL_write(s, buf, 4) == 4 && SSL_read(c, buf, sizeof buf) == 4
             && memcmp(buf, "ping", 4) == 0;
        /* the verifying side's view of the signature under test */
        if (sigtype && ok) ok = SSL_get_peer_signature_type_nid(ckey ? s : c, sigtype) == 1;
        SSL_free(s);
        SSL_free(c);
    }
    SSL_CTX_free(sc);
    SSL_CTX_free(cc);
    if (ops) *ops = gofips_rsa_ops() - o0;
    return ok;
}

static void case_tls(void) {
    static const struct { const char *alg; int pss_key, tls13, nid; } alg[] = {
        {"rsa_pss_rsae_sha256", 0, 1, EVP_PKEY_RSA_PSS}, {"rsa_pss_rsae_sha384", 0, 1, EVP_PKEY_RSA_PSS},
        {"rsa_pss_rsae_sha512", 0, 1, EVP_PKEY_RSA_PSS}, {"rsa_pss_pss_sha256", 1, 1, EVP_PKEY_RSA_PSS},
        {"rsa_pkcs1_sha256", 0, 0, EVP_PKEY_RSA}, {"rsa_pkcs1_sha384", 0, 0, EVP_PKEY_RSA},
        {"rsa_pkcs1_sha512", 0, 0, EVP_PKEY_RSA},
    };
    const char *suite12 = "ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-GCM-SHA384";
    static const struct { const char *what; int client_cert, cg, sg; } role[] = {
        {"default client -> gofips server", 0, 0, 1}, {"gofips client with a certificate -> default server", 1, 1, 0},
        {"gofips client -> gofips server", 0, 1, 1},
    };
    EVP_PKEY *rk = gen("RSA", 2048, 0, 0, NULL), *pk = gen("RSA-PSS", 2048, 0, 0, NULL);
    X509 *rx = self_signed(rk), *px = self_signed(pk);
    for (int v = 0; v < 2; v++) {
        int ver = v ? TLS1_2_VERSION : TLS1_3_VERSION;
        for (int r = 0; r < 3; r++)
            for (size_t i = 0; i < sizeof alg / sizeof alg[0]; i++) {
                if (!v && !alg[i].tls13) continue;
                EVP_PKEY *k = alg[i].pss_key ? pk : rk;
                X509 *x = alg[i].pss_key ? px : rx;
                int nid = 0, cok;
                long ops = 0;
                int ok = handshake(role[r].cg ? G : D, role[r].sg ? G : D, ver, v ? suite12 : NULL, k, x,
                                   role[r].client_cert ? k : NULL, role[r].client_cert ? x : NULL, alg[i].alg, &cok, &nid, &ops);
                CHECK(ok && nid == alg[i].nid && ops >= 1, "tls1.%d %s: %s (gofips RSA operations: %ld)", v ? 2 : 3,
                      role[r].what, alg[i].alg, ops);
            }
    }
    for (int bits = 3072; bits <= 4096; bits += 1024) {
        EVP_PKEY *k = gen("RSA", bits, 0, 0, NULL);
        X509 *x = self_signed(k);
        int cok, nid;
        long o13, o12;
        CHECK(handshake(D, G, TLS1_3_VERSION, NULL, k, x, NULL, NULL, NULL, &cok, &nid, &o13) && o13 == 1
              && handshake(D, G, TLS1_2_VERSION, suite12, k, x, NULL, NULL, NULL, &cok, &nid, &o12) && o12 == 1,
              "tls1.3 and tls1.2 default client -> gofips server: RSA-%d certificate, default signature algorithms", bits);
        X509_free(x);
        EVP_PKEY_free(k);
    }
    int cok;
    CHECK(!handshake(D, G, TLS1_2_VERSION, "AES128-GCM-SHA256", rk, rx, NULL, NULL, NULL, &cok, NULL, NULL) && cok,
          "refused: tls1.2 RSA key exchange with a gofips server");
    const char *sec0 = "ECDHE-RSA-AES128-GCM-SHA256:@SECLEVEL=0";
    CHECK(handshake(D, D, TLS1_2_VERSION, sec0, rk, rx, NULL, NULL, "RSA+SHA1", &cok, NULL, NULL)
          && !handshake(D, G, TLS1_2_VERSION, sec0, rk, rx, NULL, NULL, "RSA+SHA1", &cok, NULL, NULL) && cok,
          "refused: a client offering only RSA with SHA-1 (a default server accepts it)");
    EVP_PKEY *wk = gen("RSA", 1024, 0, 0, NULL);
    X509 *wx = self_signed(wk);
    CHECK(!handshake(D, G, TLS1_3_VERSION, NULL, wk, wx, NULL, NULL, NULL, &cok, NULL, NULL) && !cok,
          "refused: a gofips server context with a 1024-bit RSA key");
    X509_free(wx); EVP_PKEY_free(wk);
    X509_free(rx); X509_free(px);
    EVP_PKEY_free(rk); EVP_PKEY_free(pk);
}

int main(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "usage: %s <dir containing gofips.so>\n", argv[0]); return 2; }
    D = OSSL_LIB_CTX_new();
    G = OSSL_LIB_CTX_new();
    if (!OSSL_PROVIDER_load(D, "default")) { printf("default provider failed to load\n"); return 2; }
    OSSL_PROVIDER_set_default_search_path(G, argv[1]);
    GP = OSSL_PROVIDER_load(G, "gofips");
    if (!GP || !OSSL_PROVIDER_load(G, "base")) { printf("gofips/base provider failed to load\n"); return 2; }
    case_kat();
    case_cross();
    case_keys();
    case_refused();
    case_x509();
    case_tls();
    if (fails) printf("RSASIGN: %d FAILURES (%d checks)\n", fails, checks);
    else printf("RSASIGN: ALL PASS (%d checks)\n", checks);
    return fails ? 1 : 0;
}

/* curves_mlkem.c: the EC curves and ECDSA hashes, Ed25519 and ML-KEM of
 * gofips, checked against the default provider and published vectors.
 *
 *   ec       P-224, P-256, P-384, P-521: generation, import, export,
 *            parameters; ECDSA with SHA-2 and SHA-3, one-shot, streaming and
 *            pre-hashed, both directions; ECDH.
 *   det      deterministic ECDSA equals the default provider's (3.2 and
 *            later) and the RFC 6979 vector.
 *   ed25519  RFC 8032 vectors; pure and Ed25519ph with a context equal the
 *            default provider's; Ed25519ctx is refused.
 *   mlkem    ML-KEM-768 and 1024 keys and encapsulation against the default
 *            provider (3.5 and later); refused key forms.
 *   x509     certificates signed with the new keys and hashes.
 *   tls      each group and certificate type in gofips as client and server;
 *            the default lists still negotiate P-256.
 *
 * Build:  cc -o curves_mlkem curves_mlkem.c $(pkg-config --cflags --libs openssl)
 * Run:    GODEBUG=fips140=on ./curves_mlkem <dir containing gofips.so>
 */
#define OPENSSL_SUPPRESS_DEPRECATED
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/provider.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

/* absent from older headers */
#define P_NONCE "nonce-type"
#define P_INSTANCE "instance"
#define P_CONTEXT "context-string"
#define P_SEED "seed"
#define P_IKME "ikme"

static OSSL_LIB_CTX *D, *G;
static OSSL_PROVIDER *GP;
static int fails, checks, v32, v34, v35;

#define CHECK(cond, ...) do { checks++; \
    if (cond) { printf("PASS: "); } else { printf("FAIL: "); fails++; } \
    printf(__VA_ARGS__); printf("\n"); ERR_clear_error(); } while (0)

#define N(a) ((int)(sizeof(a) / sizeof((a)[0])))
#define END OSSL_PARAM_construct_end()
#define OCT(k, p, n) OSSL_PARAM_construct_octet_string(k, (void *)(p), n)
#define STR(k, s) OSSL_PARAM_construct_utf8_string(k, (char *)(s), 0)

static const unsigned char MSG[] = "handshake transcript, signed in the Go module";

static long ops(const char *name) {
    char *json = NULL, key[32];
    OSSL_PARAM p[2] = {OSSL_PARAM_construct_utf8_ptr("temperfips-ops", &json, 0), END};
    if (!OSSL_PROVIDER_get_params(GP, p) || json == NULL) return -1;
    snprintf(key, sizeof key, "\"%s\":", name);
    const char *c = strstr(json, key);
    return c ? atol(c + strlen(key)) : -1;
}

static size_t hex(const char *h, unsigned char *out) {
    size_t n = strlen(h) / 2;
    for (size_t i = 0; i < n; i++) { unsigned b; sscanf(h + 2 * i, "%2x", &b); out[i] = (unsigned char)b; }
    return n;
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

static EVP_PKEY *fromdata(OSSL_LIB_CTX *L, const char *type, int selection, OSSL_PARAM *p) {
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(L, type, NULL);
    EVP_PKEY *k = NULL;
    if (c && EVP_PKEY_fromdata_init(c) == 1) EVP_PKEY_fromdata(c, &k, selection, p);
    EVP_PKEY_CTX_free(c);
    return k;
}

static EVP_PKEY *keygen(OSSL_LIB_CTX *L, const char *type, OSSL_PARAM *p) {
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(L, type, NULL);
    EVP_PKEY *k = NULL;
    if (c && EVP_PKEY_keygen_init(c) == 1 && (!p || EVP_PKEY_CTX_set_params(c, p) == 1)) EVP_PKEY_keygen(c, &k);
    EVP_PKEY_CTX_free(c);
    return k;
}

static int pkey_check(OSSL_LIB_CTX *L, EVP_PKEY *k, int pub) {
    EVP_PKEY_CTX *c = k ? EVP_PKEY_CTX_new_from_pkey(L, k, NULL) : NULL;
    int ok = c && (pub ? EVP_PKEY_public_check(c) : EVP_PKEY_check(c)) == 1;
    EVP_PKEY_CTX_free(c);
    return ok;
}

static int same_size(EVP_PKEY *a, EVP_PKEY *b) {
    return a && b && EVP_PKEY_get_bits(a) == EVP_PKEY_get_bits(b) && EVP_PKEY_get_security_bits(a) == EVP_PKEY_get_security_bits(b)
           && EVP_PKEY_get_size(a) == EVP_PKEY_get_size(b);
}

/* the "pub" octets equal, and the size query, short and NULL-buffer rules */
static int same_pub(EVP_PKEY *a, EVP_PKEY *b) {
    unsigned char x[2048], y[2048];
    size_t n = 0, m = 0, q = 0;
    return a && b && EVP_PKEY_get_octet_string_param(a, "pub", x, sizeof x, &n) == 1
           && EVP_PKEY_get_octet_string_param(b, "pub", y, sizeof y, &m) == 1 && n == m && memcmp(x, y, n) == 0
           && EVP_PKEY_get_octet_string_param(a, "pub", NULL, 0, &q) == 1 && q == n
           && EVP_PKEY_get_octet_string_param(a, "pub", x, n - 1, &q) != 1;
}

enum { ONESHOT, STREAM };

/* 0 on refusal; params go in after the init */
static size_t dsign(OSSL_LIB_CTX *L, EVP_PKEY *k, const char *md, const OSSL_PARAM *p, int how, const unsigned char *msg, size_t mlen,
                    unsigned char *sig, size_t cap) {
    EVP_MD_CTX *m = EVP_MD_CTX_new();
    EVP_PKEY_CTX *pc = NULL;
    size_t n = cap, q = 0;
    int ok = k && EVP_DigestSignInit_ex(m, &pc, md, L, NULL, k, NULL) == 1 && (!p || EVP_PKEY_CTX_set_params(pc, p) == 1);
    if (ok && how == ONESHOT) ok = EVP_DigestSign(m, sig, &n, msg, mlen) == 1;
    if (ok && how == STREAM) {
        EVP_MD_CTX *dup = EVP_MD_CTX_new();
        ok = EVP_DigestSignUpdate(m, msg, 7) == 1 && EVP_MD_CTX_copy_ex(dup, m) == 1
             && EVP_DigestSignUpdate(m, "x", 1) == 1 && EVP_DigestSignUpdate(dup, msg + 7, mlen - 7) == 1
             && EVP_DigestSignFinal(dup, NULL, &q) == 1 && q == (size_t)EVP_PKEY_get_size(k)
             && EVP_DigestSignFinal(dup, sig, &n) == 1;
        EVP_MD_CTX_free(dup);
    }
    EVP_MD_CTX_free(m);
    return ok ? n : 0;
}

static int dverify(OSSL_LIB_CTX *L, EVP_PKEY *k, const char *md, const OSSL_PARAM *p, int how, const unsigned char *msg, size_t mlen,
                   const unsigned char *sig, size_t n) {
    EVP_MD_CTX *m = EVP_MD_CTX_new();
    EVP_PKEY_CTX *pc = NULL;
    int ok = n && k && EVP_DigestVerifyInit_ex(m, &pc, md, L, NULL, k, NULL) == 1 && (!p || EVP_PKEY_CTX_set_params(pc, p) == 1);
    if (ok && how == ONESHOT) ok = EVP_DigestVerify(m, sig, n, msg, mlen) == 1;
    if (ok && how == STREAM)
        ok = EVP_DigestVerifyUpdate(m, msg, 7) == 1 && EVP_DigestVerifyUpdate(m, msg + 7, mlen - 7) == 1
             && EVP_DigestVerifyFinal(m, sig, n) == 1;
    EVP_MD_CTX_free(m);
    return ok;
}

/* EVP_PKEY_sign or EVP_PKEY_verify (sig given) over a digest */
static size_t psign(OSSL_LIB_CTX *L, EVP_PKEY *k, const OSSL_PARAM *p, const unsigned char *h, size_t hl, unsigned char *sig, size_t cap) {
    EVP_PKEY_CTX *c = k ? EVP_PKEY_CTX_new_from_pkey(L, k, NULL) : NULL;
    size_t n = cap;
    int ok = c && EVP_PKEY_sign_init(c) == 1 && (!p || EVP_PKEY_CTX_set_params(c, p) == 1) && EVP_PKEY_sign(c, sig, &n, h, hl) == 1;
    EVP_PKEY_CTX_free(c);
    return ok ? n : 0;
}

static int pverify(OSSL_LIB_CTX *L, EVP_PKEY *k, const OSSL_PARAM *p, const unsigned char *h, size_t hl, const unsigned char *sig, size_t n) {
    EVP_PKEY_CTX *c = k ? EVP_PKEY_CTX_new_from_pkey(L, k, NULL) : NULL;
    int ok = n && c && EVP_PKEY_verify_init(c) == 1 && (!p || EVP_PKEY_CTX_set_params(c, p) == 1) && EVP_PKEY_verify(c, sig, n, h, hl) == 1;
    EVP_PKEY_CTX_free(c);
    return ok;
}

static size_t derive(OSSL_LIB_CTX *L, EVP_PKEY *k, EVP_PKEY *peer, unsigned char *out, size_t cap) {
    EVP_PKEY_CTX *c = k ? EVP_PKEY_CTX_new_from_pkey(L, k, NULL) : NULL;
    size_t n = cap, q = 0;
    int ok = c && peer && EVP_PKEY_derive_init(c) == 1 && EVP_PKEY_derive_set_peer(c, peer) == 1
             && EVP_PKEY_derive(c, NULL, &q) == 1 && EVP_PKEY_derive(c, out, &n) == 1 && q == n;
    EVP_PKEY_CTX_free(c);
    return ok ? n : 0;
}

static const char *CURVES[] = {"P-224", "P-256", "P-384", "P-521"};
/* names every EVP_get_digestbyname knows, for digests G cannot fetch */
static const struct { const char *name; int oid; } MD[] = {
    {"SHA224", 1}, {"SHA256", 1}, {"SHA384", 1}, {"SHA512", 1}, {"SHA512-224", 0}, {"SHA512-256", 0},
    {"SHA3-224", 1}, {"SHA3-256", 1}, {"SHA3-384", 1}, {"SHA3-512", 1}};

static size_t digest(const char *md, unsigned char *out) {
    size_t n = 0;
    return EVP_Q_digest(D, md, NULL, MSG, sizeof MSG, out, &n) == 1 ? n : 0;
}

static size_t alg_id(OSSL_LIB_CTX *L, EVP_PKEY *k, const char *md, unsigned char *out, size_t cap) {
    EVP_MD_CTX *m = EVP_MD_CTX_new();
    EVP_PKEY_CTX *pc = NULL;
    OSSL_PARAM p[2] = {OCT(OSSL_SIGNATURE_PARAM_ALGORITHM_ID, out, cap), END};
    int ok = k && EVP_DigestSignInit_ex(m, &pc, md, L, NULL, k, NULL) == 1 && EVP_PKEY_CTX_get_params(pc, NULL) == 1
             && EVP_PKEY_CTX_get_params(pc, p) == 1 && OSSL_PARAM_modified(p);
    EVP_MD_CTX_free(m);
    return ok ? p[0].return_size : 0;
}

static void case_ec(void) {
    unsigned char a[256], b[256], h[64];
    for (int i = 0; i < N(CURVES); i++) {
        const char *cn = CURVES[i];
        EVP_PKEY *g = EVP_PKEY_Q_keygen(G, NULL, "EC", cn), *d = EVP_PKEY_Q_keygen(D, NULL, "EC", cn);
        EVP_PKEY *g_d = priv_in(D, g), *d_g = priv_in(G, d), *dp_g = pub_in(G, d), *gp_d = pub_in(D, g);
        EVP_PKEY *dup = g ? EVP_PKEY_dup(g) : NULL;
        char n1[32] = "", n2[32] = "-";
        size_t l;
        CHECK(g && EVP_PKEY_get0_provider(g) == GP && d_g && EVP_PKEY_get0_provider(d_g) == GP, "ec %s: generated and imported in gofips", cn);
        CHECK(g_d && EVP_PKEY_get_group_name(g, n1, sizeof n1, &l) == 1 && EVP_PKEY_get_group_name(g_d, n2, sizeof n2, &l) == 1
              && !strcmp(n1, n2) && same_size(g, g_d), "ec %s: group %s, %d bits, %d security bits, signatures up to %d bytes, as the default provider",
              cn, n1, EVP_PKEY_get_bits(g), EVP_PKEY_get_security_bits(g), EVP_PKEY_get_size(g));
        CHECK(same_pub(g, g_d) && same_pub(d_g, d) && same_pub(dp_g, d) && same_pub(gp_d, g), "ec %s: private and public keys pass both ways", cn);
        CHECK(pkey_check(G, g, 0) && pkey_check(G, d_g, 0) && pkey_check(G, dp_g, 1) && pkey_check(D, g_d, 0), "ec %s: keys check in both providers", cn);
        CHECK(dup && EVP_PKEY_eq(dup, g) == 1 && EVP_PKEY_eq(dup, d_g) != 1 && EVP_PKEY_eq(d_g, dp_g) == 1, "ec %s: duplicate and match", cn);
        for (int j = 0; j < N(MD); j++) {
            const char *md = MD[j].name;
            int ok = 1;
            for (int how = ONESHOT; how <= STREAM; how++) {
                size_t n = dsign(G, g, md, NULL, how, MSG, sizeof MSG, a, sizeof a), m = dsign(D, d, md, NULL, how, MSG, sizeof MSG, b, sizeof b);
                ok = ok && dverify(D, g_d, md, NULL, how, MSG, sizeof MSG, a, n) && dverify(G, dp_g, md, NULL, how, MSG, sizeof MSG, b, m)
                     && !dverify(G, dp_g, md, NULL, how, MSG, sizeof MSG - 1, b, m) && !dverify(G, dp_g, md, NULL, how, MSG, sizeof MSG, a, n)
                     && !dverify(G, dp_g, MD[(j + 1) % N(MD)].name, NULL, how, MSG, sizeof MSG, b, m);
            }
            CHECK(ok, "ecdsa %s %s: signatures verify both ways, one-shot and streaming; a wrong message, key or digest does not", cn, md);
            size_t hl = digest(md, h);
            OSSL_PARAM p[2] = {STR("digest", md), END};
            size_t n = psign(G, g, p, h, hl, a, sizeof a), m = psign(D, d, p, h, hl, b, sizeof b);
            CHECK(pverify(D, g_d, p, h, hl, a, n) && pverify(G, dp_g, p, h, hl, b, m) && !psign(G, g, p, h, hl - 1, a, sizeof a),
                  "ecdsa %s %s: pre-hashed signatures verify both ways; a digest of another length is refused", cn, md);
        }
        unsigned char s1[80], s2[80];
        size_t n = derive(G, d_g, gp_d ? pub_in(G, gp_d) : NULL, s1, sizeof s1), m = derive(D, g_d, d, s2, sizeof s2);
        if (i == 0) CHECK(!n && m, "refused: ecdh %s (crypto/ecdh has no P-224)", cn);
        else CHECK(n && n == m && !memcmp(s1, s2, n) && derive(G, d_g, g, s1, n - 1) == 0, "ecdh %s: the default provider's secret; a short buffer is refused", cn);
        CHECK(!derive(G, g, EVP_PKEY_Q_keygen(G, NULL, "EC", CURVES[(i + 1) % 4]), s1, sizeof s1), "refused: ecdh %s with a key on another curve", cn);
        EVP_PKEY_free(g); EVP_PKEY_free(d); EVP_PKEY_free(g_d); EVP_PKEY_free(d_g); EVP_PKEY_free(dp_g); EVP_PKEY_free(gp_d); EVP_PKEY_free(dup);
    }
    EVP_PKEY *g = EVP_PKEY_Q_keygen(G, NULL, "EC", "P-521"), *d = priv_in(D, g);
    for (int j = 0; j < N(MD); j++) {
        size_t n = alg_id(G, g, MD[j].name, a, sizeof a), m = alg_id(D, d, MD[j].name, b, sizeof b);
        if (MD[j].oid) CHECK(n && n == m && !memcmp(a, b, n), "ecdsa %s: the default provider's algorithm identifier", MD[j].name);
        else CHECK(!n, "ecdsa %s: no algorithm identifier exists", MD[j].name);
    }
    static const char *no_curve[] = {"secp256k1", "brainpoolP256r1", "prime192v1", "X25519", ""};
    for (int j = 0; j < N(no_curve); j++) {
        OSSL_PARAM p[2] = {STR("group", no_curve[j]), END};
        CHECK(!keygen(G, "EC", p), "refused: EC key generation, group '%s'", no_curve[j]);
    }
    EVP_PKEY *k1 = EVP_PKEY_Q_keygen(D, NULL, "EC", "secp256k1");
    if (k1) {
        /* libcrypto may parse the private key itself; no provider holds it */
        EVP_PKEY *r = priv_in(G, k1);
        CHECK(!pub_in(G, k1) && (!r || !EVP_PKEY_get0_provider(r)) && !dsign(G, r, "SHA2-256", NULL, ONESHOT, MSG, sizeof MSG, a, sizeof a),
              "refused: a secp256k1 key does not import or sign");
        EVP_PKEY_free(r);
    }
    EVP_PKEY_free(k1);
    static const char *no_md[] = {"SHA1", "MD5", "SM3", "BLAKE2B-512"};
    for (int j = 0; j < N(no_md); j++)
        CHECK(!dsign(G, g, no_md[j], NULL, ONESHOT, MSG, sizeof MSG, a, sizeof a) && !dverify(G, g, no_md[j], NULL, ONESHOT, MSG, sizeof MSG, a, 100),
              "refused: ecdsa with %s", no_md[j]);

    /* contexts */
    EVP_MD_CTX *m = EVP_MD_CTX_new();
    EVP_PKEY_CTX *pc = NULL;
    size_t n = 0, l = 0, dsz = 0;
    unsigned nt = 9;
    char nm[32] = "";
    unsigned two = 2, one = 1;
    OSSL_PARAM bad_md[2] = {STR("digest", "SHA1"), END}, other[2] = {STR("digest", "SHA2-256"), END}, same[2] = {STR("digest", "SHA2-512"), END};
    OSSL_PARAM bad_nt[3] = {OSSL_PARAM_construct_uint(P_NONCE, &two), STR("digest", "SHA2-512"), END};
    OSSL_PARAM part[3] = {OSSL_PARAM_construct_uint(P_NONCE, &one), STR("digest", "SHA1"), END};
    OSSL_PARAM get[4] = {OSSL_PARAM_construct_uint(P_NONCE, &nt), STR("digest", nm), OSSL_PARAM_construct_size_t("digest-size", &dsz), END};
    get[1].data_size = sizeof nm;
    CHECK(EVP_DigestSignInit_ex(m, &pc, "SHA2-512", G, NULL, g, NULL) == 1 && EVP_PKEY_CTX_set_params(pc, bad_md) != 1
          && EVP_PKEY_CTX_set_params(pc, other) != 1 && EVP_PKEY_CTX_set_params(pc, bad_nt) != 1 && EVP_PKEY_CTX_set_params(pc, part) != 1
          && EVP_PKEY_CTX_set_params(pc, same) == 1, "ecdsa context: another digest or nonce type 2 is refused");
    CHECK(EVP_PKEY_CTX_get_params(pc, get) == 1 && nt == 0 && !strcmp(nm, "SHA2-512") && dsz == 64,
          "ecdsa context: refused parameters change nothing (nonce type %u, %s, %zu bytes)", nt, nm, dsz);
    CHECK(EVP_DigestSign(m, NULL, &n, MSG, sizeof MSG) == 1 && n == 139 && (l = 100, EVP_DigestSign(m, a, &l, MSG, sizeof MSG)) != 1,
          "ecdsa context: the size query is the maximum; a short buffer is refused");
    CHECK(EVP_DigestSign(m, a, &n, NULL, 5) != 1, "refused: a NULL message with a length");
    EVP_MD_CTX_free(m);
    CHECK(!psign(G, g, NULL, a, 64, b, sizeof b) && !psign(G, g, bad_md, a, 20, b, sizeof b), "refused: a pre-hashed signature with no digest set, or SHA-1");
    EVP_PKEY *pubonly = pub_in(G, g);
    CHECK(pubonly && !dsign(G, pubonly, "SHA2-512", NULL, ONESHOT, MSG, sizeof MSG, a, sizeof a), "refused: signing with a public key");
    EVP_PKEY_free(pubonly);
    /* a private value that is not the point's */
    unsigned char pt[133], sc[66];
    memset(sc, 0, sizeof sc);
    sc[65] = 5;
    EVP_PKEY_get_octet_string_param(g, "pub", pt, sizeof pt, &l);
    OSSL_PARAM kp[] = {STR("group", "P-521"), OCT("pub", pt, l), OSSL_PARAM_construct_BN("priv", sc, sizeof sc), END};
    CHECK(!fromdata(G, "EC", EVP_PKEY_KEYPAIR, kp), "refused: a P-521 key pair whose halves do not match");
    pt[40] ^= 1;
    kp[2] = END;
    EVP_PKEY *off = fromdata(G, "EC", EVP_PKEY_PUBLIC_KEY, kp);
    CHECK(!pkey_check(G, off, 1), "refused: a P-521 point off the curve does not check");
    EVP_PKEY_free(off);
    EVP_PKEY_free(g); EVP_PKEY_free(d);
}

static void case_det(void) {
    unsigned one = 1;
    OSSL_PARAM p[2] = {OSSL_PARAM_construct_uint(P_NONCE, &one), END};
    unsigned char a[256], b[256];
    for (int i = 0; i < N(CURVES); i++) {
        EVP_PKEY *g = EVP_PKEY_Q_keygen(G, NULL, "EC", CURVES[i]), *d = priv_in(D, g);
        for (int j = 0; j < N(MD); j++) {
            const char *md = MD[j].name;
            size_t n = dsign(G, g, md, p, ONESHOT, MSG, sizeof MSG, a, sizeof a), m = dsign(G, g, md, p, STREAM, MSG, sizeof MSG, b, sizeof b);
            int ok = n && n == m && !memcmp(a, b, n) && dverify(D, d, md, NULL, ONESHOT, MSG, sizeof MSG, a, n);
            if (v32) {
                m = dsign(D, d, md, p, ONESHOT, MSG, sizeof MSG, b, sizeof b);
                ok = ok && n == m && !memcmp(a, b, n);
            }
            CHECK(ok, "deterministic ecdsa %s %s: one-shot equals streaming%s", CURVES[i], md, v32 ? " equals the default provider" : "; verifies in the default provider");
        }
        size_t n = dsign(G, g, "SHA2-256", NULL, ONESHOT, MSG, sizeof MSG, a, sizeof a), m = dsign(G, g, "SHA2-256", NULL, ONESHOT, MSG, sizeof MSG, b, sizeof b);
        CHECK(n && m && (n != m || memcmp(a, b, n)), "ecdsa %s: without the nonce type, two signatures differ", CURVES[i]);
        EVP_PKEY_free(g); EVP_PKEY_free(d);
    }
    /* RFC 6979 A.2.5, P-256 with SHA-256, "sample" */
    unsigned char d_[32], le[32], pt[65], rs[64];
    size_t n;
    hex("C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721", d_);
    hex("0460FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB67903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299", pt);
    hex("EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8", rs);
    for (int i = 0; i < 32; i++) le[i] = d_[31 - i];
    OSSL_PARAM kp[] = {STR("group", "P-256"), OCT("pub", pt, 65), OSSL_PARAM_construct_BN("priv", le, 32), END};
    EVP_PKEY *k = fromdata(G, "EC", EVP_PKEY_KEYPAIR, kp);
    n = dsign(G, k, "SHA2-256", p, ONESHOT, (const unsigned char *)"sample", 6, a, sizeof a);
    /* both halves have the top bit set: 30 46 02 21 00 r 02 21 00 s */
    CHECK(n == 72 && !memcmp(a + 5, rs, 32) && !memcmp(a + 40, rs + 32, 32), "deterministic ecdsa: RFC 6979 A.2.5 vector");
    EVP_PKEY_free(k);
}

static void case_ed25519(void) {
    unsigned char seed[32], pub[32], want[64], a[128], b[128], big[256];
    memset(big, 'c', sizeof big);
    EVP_PKEY *k;
    size_t n, m;
    OSSL_PARAM kp[3] = {OCT("priv", seed, 32), OCT("pub", pub, 32), END};
    OSSL_PARAM ph[2] = {STR(P_INSTANCE, "Ed25519ph"), END};
    OSSL_PARAM phc[3] = {STR(P_INSTANCE, "Ed25519ph"), OCT(P_CONTEXT, "context", 7), END};
    OSSL_PARAM phmax[3] = {OCT(P_CONTEXT, big, 255), STR(P_INSTANCE, "Ed25519ph"), END};
    OSSL_PARAM phover[3] = {STR(P_INSTANCE, "Ed25519ph"), OCT(P_CONTEXT, big, 256), END};
    OSSL_PARAM cx[3] = {STR(P_INSTANCE, "Ed25519ctx"), OCT(P_CONTEXT, "context", 7), END};
    OSSL_PARAM purec[2] = {OCT(P_CONTEXT, "context", 7), END};
    OSSL_PARAM pure[2] = {STR(P_INSTANCE, "Ed25519"), END};
    OSSL_PARAM ed448[2] = {STR(P_INSTANCE, "Ed448"), END};

    /* RFC 8032 7.1 test 1 (empty message) and 7.3 (Ed25519ph, "abc") */
    hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60", seed);
    hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", pub);
    hex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b", want);
    k = fromdata(G, "ED25519", EVP_PKEY_KEYPAIR, kp);
    n = dsign(G, k, NULL, NULL, ONESHOT, (const unsigned char *)"", 0, a, sizeof a);
    CHECK(n == 64 && !memcmp(a, want, 64) && dverify(G, k, NULL, NULL, ONESHOT, (const unsigned char *)"", 0, want, 64), "ed25519: RFC 8032 test 1");
    n = dsign(G, k, NULL, NULL, ONESHOT, NULL, 0, a, sizeof a);
    CHECK(n == 64 && !memcmp(a, want, 64), "ed25519: an empty message as NULL");
    EVP_PKEY_free(k);
    hex("833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42", seed);
    hex("ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf", pub);
    EVP_PKEY *seedonly = EVP_PKEY_new_raw_private_key_ex(G, "ED25519", NULL, seed, 32);
    CHECK(EVP_PKEY_get_octet_string_param(seedonly, "pub", b, sizeof b, &m) == 1 && m == 32 && !memcmp(b, pub, 32), "ed25519: the public key follows from the private one");
    hex("98a70222f0b8121aa9d30f813d683f809e462b469c7ff87639499bb94e6dae4131f85042463c2a355a2003d062adf5aaa10b8c61e636062aaad11c2a26083406", want);
    n = dsign(G, seedonly, NULL, ph, ONESHOT, (const unsigned char *)"abc", 3, a, sizeof a);
    CHECK(n == 64 && !memcmp(a, want, 64), "ed25519ph: RFC 8032 7.3");
    unsigned char h[64];
    EVP_Q_digest(D, "SHA2-512", NULL, "abc", 3, h, &m);
    n = psign(G, seedonly, ph, h, 64, a, sizeof a);
    CHECK(n == 64 && !memcmp(a, want, 64) && pverify(G, seedonly, ph, h, 64, want, 64) && !psign(G, seedonly, ph, h, 63, a, sizeof a),
          "ed25519ph: the same from the SHA-512 digest; another length is refused");
    CHECK(!psign(G, seedonly, NULL, h, 64, a, sizeof a) && !pverify(G, seedonly, NULL, h, 64, want, 64), "refused: a digest with pure Ed25519");
    pub[0] ^= 1;
    CHECK(!fromdata(G, "ED25519", EVP_PKEY_KEYPAIR, kp), "refused: an Ed25519 key pair whose halves do not match");
    OSSL_PARAM shortk[2] = {OCT("priv", seed, 31), END}, none[1] = {END};
    CHECK(!fromdata(G, "ED25519", EVP_PKEY_KEYPAIR, shortk) && !fromdata(G, "ED25519", EVP_PKEY_KEYPAIR, none), "refused: a 31-byte key, no key");
    memset(pub, 0, 32);
    pub[0] = 2; /* y = 2 is on no point */
    OSSL_PARAM badpub[2] = {OCT("pub", pub, 32), END};
    k = fromdata(G, "ED25519", EVP_PKEY_PUBLIC_KEY, badpub);
    CHECK(!pkey_check(G, k, 1) && !dverify(G, k, NULL, NULL, ONESHOT, MSG, sizeof MSG, want, 64), "refused: a public key that is not a point");
    EVP_PKEY_free(k);
    EVP_PKEY_free(seedonly);

    EVP_PKEY *g = keygen(G, "ED25519", NULL), *d = keygen(D, "ED25519", NULL), *g_d = priv_in(D, g), *d_g = priv_in(G, d), *dp_g = pub_in(G, d);
    EVP_PKEY *dup = EVP_PKEY_dup(g);
    CHECK(g && EVP_PKEY_get0_provider(g) == GP && d_g && EVP_PKEY_get0_provider(d_g) == GP && same_size(g, g_d) && same_pub(g, g_d) && same_pub(d_g, d) && same_pub(dp_g, d),
          "ed25519: generated in gofips; keys pass both ways; %d bits, %d security bits, as the default provider", EVP_PKEY_get_bits(g), EVP_PKEY_get_security_bits(g));
    n = sizeof a; m = sizeof b;
    CHECK(EVP_PKEY_get_raw_private_key(g, a, &n) == 1 && EVP_PKEY_get_raw_private_key(g_d, b, &m) == 1 && n == 32 && m == 32 && !memcmp(a, b, 32)
          && EVP_PKEY_get_raw_private_key(dp_g, a, &n) != 1, "ed25519: raw private key; a public key has none");
    CHECK(dup && EVP_PKEY_eq(dup, g) == 1 && EVP_PKEY_eq(g, d_g) != 1 && EVP_PKEY_eq(d_g, dp_g) == 1 && pkey_check(G, g, 0) && pkey_check(G, dp_g, 1) && !pkey_check(G, dp_g, 0),
          "ed25519: duplicate, match and check");
    char mdn[16] = "x";
    CHECK(EVP_PKEY_get_default_digest_name(g, mdn, sizeof mdn) == 2 && !strcmp(mdn, "UNDEF"), "ed25519: mandatory digest: none");
    static const struct { const char *what; int i, on30; } inst[] = {{"pure", 0, 1}, {"pure, named", 1, 0}, {"Ed25519ph", 2, 0}, {"Ed25519ph, 7-byte context", 3, 0}, {"Ed25519ph, 255-byte context", 4, 0}};
    OSSL_PARAM *ip[] = {NULL, pure, ph, phc, phmax};
    for (int i = 0; i < N(inst); i++) {
        long o = ops("eddsa");
        n = dsign(G, g, NULL, ip[i], ONESHOT, MSG, sizeof MSG, a, sizeof a);
        int ok = n == 64 && dverify(G, g, NULL, ip[i], ONESHOT, MSG, sizeof MSG, a, 64) && ops("eddsa") == o + 2
                 && !dverify(G, g, NULL, ip[(i + 2) % 5], ONESHOT, MSG, sizeof MSG, a, 64) && !dverify(G, g, NULL, ip[i], ONESHOT, MSG, 5, a, 64)
                 && !dverify(G, d_g, NULL, ip[i], ONESHOT, MSG, sizeof MSG, a, 64) && !dverify(G, g, NULL, ip[i], ONESHOT, MSG, sizeof MSG, a, 63);
        if (v32 || inst[i].on30) {
            m = dsign(D, g_d, NULL, ip[i], ONESHOT, MSG, sizeof MSG, b, sizeof b);
            ok = ok && m == 64 && !memcmp(a, b, 64);
        }
        CHECK(ok, "ed25519 %s: signs and verifies%s; a wrong instance, message, key or length does not", inst[i].what, v32 || inst[i].on30 ? ", the default provider's signature" : "");
    }
    CHECK(!dsign(G, g, NULL, cx, ONESHOT, MSG, sizeof MSG, a, sizeof a) && !dsign(G, g, NULL, purec, ONESHOT, MSG, sizeof MSG, a, sizeof a), "refused: Ed25519ctx, and a context with pure Ed25519");
    CHECK(!dsign(G, g, NULL, phover, ONESHOT, MSG, sizeof MSG, a, sizeof a) && !dsign(G, g, NULL, ed448, ONESHOT, MSG, sizeof MSG, a, sizeof a), "refused: a 256-byte context, Ed448");
    CHECK(!dsign(G, g, "SHA2-512", NULL, ONESHOT, MSG, sizeof MSG, a, sizeof a) && !dsign(G, g, NULL, NULL, STREAM, MSG, sizeof MSG, a, sizeof a),
          "refused: a named digest, streaming (as the default provider)");
    CHECK(!dsign(G, dp_g, NULL, NULL, ONESHOT, MSG, sizeof MSG, a, sizeof a), "refused: signing with a public key");
    EVP_MD_CTX *mc = EVP_MD_CTX_new(), *md = EVP_MD_CTX_new();
    EVP_PKEY_CTX *pc = NULL;
    n = 0; m = 63;
    CHECK(EVP_DigestSignInit_ex(mc, &pc, NULL, G, NULL, g, phc) == 1 && EVP_PKEY_CTX_set_params(pc, cx) != 1 && EVP_PKEY_CTX_set_params(pc, phover) != 1
          && EVP_DigestSign(mc, NULL, &n, MSG, sizeof MSG) == 1 && n == 64 && EVP_MD_CTX_copy_ex(md, mc) == 1
          && EVP_DigestSign(mc, b, &m, MSG, sizeof MSG) != 1 && (m = 64, EVP_DigestSign(md, b, &m, MSG, sizeof MSG)) == 1
          && dverify(G, g, NULL, phc, ONESHOT, MSG, sizeof MSG, b, m),
          "ed25519 context: parameters at init hold after refused ones and in a duplicate; size query; a short buffer is refused");
    EVP_MD_CTX_free(mc); EVP_MD_CTX_free(md);
    n = alg_id(G, g, NULL, a, sizeof a); m = alg_id(D, g_d, NULL, b, sizeof b);
    CHECK(n && n == m && !memcmp(a, b, n), "ed25519: the default provider's algorithm identifier");
#if OPENSSL_VERSION_NUMBER >= 0x30400000L
    if (v34) {
        static const char *alg[] = {"ED25519", "ED25519ph"};
        for (int i = 0; i < 2; i++) {
            EVP_SIGNATURE *sg = EVP_SIGNATURE_fetch(G, alg[i], NULL), *sd = EVP_SIGNATURE_fetch(D, alg[i], NULL);
            EVP_PKEY_CTX *cg = EVP_PKEY_CTX_new_from_pkey(G, g, NULL), *cd = EVP_PKEY_CTX_new_from_pkey(D, g_d, NULL);
            n = m = 64;
            CHECK(sg && sd && EVP_PKEY_sign_message_init(cg, sg, NULL) == 1 && EVP_PKEY_sign(cg, a, &n, MSG, sizeof MSG) == 1
                  && EVP_PKEY_sign_message_init(cd, sd, NULL) == 1 && EVP_PKEY_sign(cd, b, &m, MSG, sizeof MSG) == 1 && !memcmp(a, b, 64)
                  && EVP_PKEY_verify_message_init(cg, sg, NULL) == 1 && EVP_PKEY_verify(cg, a, 64, MSG, sizeof MSG) == 1
                  && EVP_PKEY_sign_message_init(cg, sg, pure) != 1, "ed25519: EVP_PKEY_sign_message_init with %s equals the default provider; the instance is fixed", alg[i]);
            EVP_PKEY_CTX_free(cg); EVP_PKEY_CTX_free(cd);
            EVP_SIGNATURE_free(sg); EVP_SIGNATURE_free(sd);
        }
        CHECK(!EVP_SIGNATURE_fetch(G, "ED25519ctx", NULL), "refused: fetching ED25519ctx");
    }
#endif
    CHECK(!keygen(G, "ED448", NULL) && !keygen(G, "X25519", NULL), "refused: Ed448 and X25519 keys");
    EVP_PKEY_free(g); EVP_PKEY_free(d); EVP_PKEY_free(g_d); EVP_PKEY_free(d_g); EVP_PKEY_free(dp_g); EVP_PKEY_free(dup);
}

static int encap(OSSL_LIB_CTX *L, EVP_PKEY *k, unsigned char *ct, size_t *cl, unsigned char *ss, size_t *sl) {
    EVP_PKEY_CTX *c = k ? EVP_PKEY_CTX_new_from_pkey(L, k, NULL) : NULL;
    int ok = c && EVP_PKEY_encapsulate_init(c, NULL) == 1 && EVP_PKEY_encapsulate(c, ct, cl, ss, sl) == 1;
    EVP_PKEY_CTX_free(c);
    return ok;
}

static int decap(OSSL_LIB_CTX *L, EVP_PKEY *k, const unsigned char *ct, size_t cl, unsigned char *ss, size_t *sl) {
    EVP_PKEY_CTX *c = k ? EVP_PKEY_CTX_new_from_pkey(L, k, NULL) : NULL;
    int ok = c && EVP_PKEY_decapsulate_init(c, NULL) == 1 && EVP_PKEY_decapsulate(c, ss, sl, ct, cl) == 1;
    EVP_PKEY_CTX_free(c);
    return ok;
}

/* encapsulates to pub in PL, decapsulates with priv in SL */
static int kem_pass(OSSL_LIB_CTX *PL, EVP_PKEY *pub, OSSL_LIB_CTX *SL, EVP_PKEY *priv, size_t ctlen, size_t sslen) {
    static unsigned char ct[4096];
    unsigned char s1[128], s2[128];
    size_t cl = 0, sl = 0, tl = 0;
    if (!encap(PL, pub, NULL, &cl, NULL, &sl) || cl != ctlen || sl != sslen) return 0;
    if (!encap(PL, pub, ct, &cl, s1, &sl) || !decap(SL, priv, ct, cl, NULL, &tl) || tl != sslen || !decap(SL, priv, ct, cl, s2, &tl)) return 0;
    if (memcmp(s1, s2, sslen)) return 0;
    ct[cl - 1] ^= 1; /* implicit rejection: another secret, no error */
    if (!decap(SL, priv, ct, cl, s2, &tl) || !memcmp(s1, s2, sslen)) return 0;
    return !decap(SL, priv, ct, cl - 1, s2, &tl);
}

static void case_squeeze(void) {
#if OPENSSL_VERSION_NUMBER >= 0x30300000L
    /* OpenSSL's ML-KEM key decoder squeezes SHAKE from the provider */
    static const char *x[] = {"SHAKE128", "SHAKE256"};
    for (int i = 0; i < 2; i++) {
        unsigned char o[2][500];
        int ok = 1;
        for (int j = 0; j < 2; j++) {
            EVP_MD *md = EVP_MD_fetch(j ? G : D, x[i], NULL);
            EVP_MD_CTX *m = EVP_MD_CTX_new(), *c = EVP_MD_CTX_new();
            ok = ok && EVP_DigestInit_ex2(m, md, NULL) == 1 && EVP_DigestUpdate(m, MSG, sizeof MSG) == 1 && EVP_DigestSqueeze(m, o[j], 3) == 1
                 && EVP_MD_CTX_copy_ex(c, m) == 1 && EVP_DigestSqueeze(c, o[j] + 3, 200) == 1 && EVP_DigestSqueeze(c, o[j] + 203, 297) == 1
                 && (!j || EVP_DigestUpdate(m, "x", 1) != 1) && EVP_DigestFinalXOF(m, o[j], 9) != 1 && EVP_DigestInit_ex2(m, md, NULL) == 1
                 && EVP_DigestUpdate(m, "x", 1) == 1;
            EVP_MD_CTX_free(m); EVP_MD_CTX_free(c);
            EVP_MD_free(md);
        }
        CHECK(ok && !memcmp(o[0], o[1], 500), "%s: squeezed output equals the default provider's; no input or final after it", x[i]);
    }
#endif
}

static void case_mlkem(void) {
    /* the SHA-256 of the public key OpenSSL 3.5 derives from the seed 00 01 .. 3f */
    static const struct { const char *name, *hash; size_t ek, ct; } K[] = {
        {"ML-KEM-768", "0b7934c83125c788995e2ba6bd761e33046b3e40571be53e023309a29f398cc9", 1184, 1088},
        {"ML-KEM-1024", "c7b8fa0aa471d5ae18922d6ccad5b31e1d84f92ae723abfd13747018740a8530", 1568, 1568}};
    unsigned char seed[64], a[4096], b[4096], h[32], want[32], ss[64];
    size_t n, m;
    for (int i = 0; i < 64; i++) seed[i] = (unsigned char)i;
    for (int i = 0; i < N(K); i++) {
        const char *nm = K[i].name;
        OSSL_PARAM sp[2] = {OCT(P_SEED, seed, 64), END};
        long o = ops("kem");
        EVP_PKEY *g = keygen(G, nm, NULL), *s = fromdata(G, nm, EVP_PKEY_KEYPAIR, sp), *s2 = keygen(G, nm, sp);
        CHECK(g && EVP_PKEY_get0_provider(g) == GP && kem_pass(G, g, G, g, K[i].ct, 32) && ops("kem") == o + 3,
              "%s: generated in gofips; encapsulate and decapsulate; a changed ciphertext gives another secret, a short one is refused", nm);
        hex(K[i].hash, want);
        CHECK(s && EVP_PKEY_get_octet_string_param(s, "pub", a, sizeof a, &n) == 1 && n == K[i].ek && EVP_Q_digest(D, "SHA2-256", NULL, a, n, h, &m) == 1
              && !memcmp(h, want, 32) && EVP_PKEY_eq(s, s2) == 1 && EVP_PKEY_eq(s, g) != 1, "%s: the known public key of a seed, imported or at generation", nm);
        CHECK(EVP_PKEY_get_octet_string_param(s, P_SEED, b, sizeof b, &n) == 1 && n == 64 && !memcmp(b, seed, 64)
              && EVP_PKEY_get_octet_string_param(s, P_SEED, NULL, 0, &n) == 1 && n == 64 && EVP_PKEY_get_octet_string_param(s, P_SEED, b, 63, &n) != 1
              && EVP_PKEY_get_octet_string_param(s, "priv", b, sizeof b, &n) != 1, "%s: the seed reads back; the expanded private key is not available", nm);
        CHECK(pkey_check(G, s, 0) && pkey_check(G, s, 1) && EVP_PKEY_get_bits(s) == (i ? 1024 : 768) && EVP_PKEY_get_security_bits(s) == (i ? 256 : 192)
              && EVP_PKEY_get_size(s) == (int)K[i].ct, "%s: check, %d bits, %d security bits", nm, EVP_PKEY_get_bits(s), EVP_PKEY_get_security_bits(s));
        /* a public key */
        OSSL_PARAM pp[2] = {OCT("pub", a, K[i].ek), END};
        EVP_PKEY *pub = fromdata(G, nm, EVP_PKEY_PUBLIC_KEY, pp), *dup = EVP_PKEY_dup(s), *pdup = pub ? EVP_PKEY_dup(pub) : NULL;
        n = 32;
        CHECK(pub && EVP_PKEY_eq(pub, s) == 1 && kem_pass(G, pub, G, s, K[i].ct, 32) && kem_pass(G, pdup, G, dup, K[i].ct, 32)
              && !decap(G, pub, b, K[i].ct, ss, &n), "%s: a public key encapsulates and does not decapsulate; duplicates", nm);
        pp[0] = OCT("pub", a, K[i].ek - 1);
        CHECK(!fromdata(G, nm, EVP_PKEY_PUBLIC_KEY, pp), "refused: %s public key of the wrong length", nm);
        memset(a, 0xff, K[i].ek); /* coefficients not reduced mod q */
        pp[0] = OCT("pub", a, K[i].ek);
        CHECK(!fromdata(G, nm, EVP_PKEY_PUBLIC_KEY, pp), "refused: %s public key that is not reduced", nm);
        OSSL_PARAM sh[2] = {OCT(P_SEED, seed, 63), END}, ex[2] = {OCT("priv", a, 2 * K[i].ek + 32), END};
        CHECK(!fromdata(G, nm, EVP_PKEY_KEYPAIR, sh) && !keygen(G, nm, sh) && !fromdata(G, nm, EVP_PKEY_KEYPAIR, ex), "refused: %s 63-byte seed, expanded private key without its seed", nm);
        /* short buffers, NULL lengths, caller-chosen randomness */
        EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_pkey(G, s, NULL);
        OSSL_PARAM ik[2] = {OCT(P_IKME, seed, 32), END};
        size_t cl = K[i].ct - 1, sl = 32, cl2 = K[i].ct, sl2 = 31;
        CHECK(EVP_PKEY_encapsulate_init(c, NULL) == 1 && EVP_PKEY_encapsulate(c, b, &cl, ss, &sl) != 1 && EVP_PKEY_encapsulate(c, b, &cl2, ss, &sl2) != 1
              && EVP_PKEY_CTX_set_params(c, ik) != 1 && (cl2 = K[i].ct, sl2 = 32, EVP_PKEY_encapsulate(c, b, &cl2, ss, &sl2)) == 1,
              "refused: %s short buffers, caller-chosen randomness; the context stays usable", nm);
        EVP_PKEY_CTX_free(c);
        c = EVP_PKEY_CTX_new_from_pkey(G, s, NULL);
        CHECK(EVP_PKEY_encapsulate_init(c, ik) != 1, "refused: %s caller-chosen randomness at init", nm);
        EVP_PKEY_CTX_free(c);
        if (v35) {
            EVP_PKEY *d = keygen(D, nm, NULL), *ds = fromdata(D, nm, EVP_PKEY_KEYPAIR, sp), *d_g = priv_in(G, d), *g_d = priv_in(D, g), *dp_g = pub_in(G, d), *gp_d = pub_in(D, g);
            CHECK(same_pub(s, ds) && same_size(s, ds) && same_pub(d_g, d) && same_pub(g_d, g) && same_pub(dp_g, d) && same_pub(gp_d, g) && EVP_PKEY_get0_provider(d_g) == GP,
                  "%s: PKCS#8 and SubjectPublicKeyInfo keys pass both ways; sizes as the default provider", nm);
            CHECK(kem_pass(D, gp_d, G, g, K[i].ct, 32) && kem_pass(G, dp_g, D, d, K[i].ct, 32) && kem_pass(D, d, G, d_g, K[i].ct, 32) && kem_pass(G, g, D, g_d, K[i].ct, 32),
                  "%s: encapsulation passes both ways with the default provider", nm);
            unsigned char dk[3200];
            size_t dl = 0;
            EVP_PKEY_get_octet_string_param(ds, "priv", dk, sizeof dk, &dl);
            OSSL_PARAM both[3] = {OCT(P_SEED, seed, 64), OCT("priv", dk, dl), END}, only[2] = {OCT("priv", dk, dl), END};
            EVP_PKEY *t = fromdata(G, nm, EVP_PKEY_KEYPAIR, both);
            CHECK(t && EVP_PKEY_eq(t, s) == 1 && !fromdata(G, nm, EVP_PKEY_KEYPAIR, only), "%s: a valid expanded key imports with its seed and not without it", nm);
            EVP_PKEY_free(t);
            dk[dl - 1] ^= 1;
            t = fromdata(G, nm, EVP_PKEY_KEYPAIR, both);
            CHECK(!t, "refused: %s expanded key that is not the seed's", nm);
            EVP_PKEY_free(d); EVP_PKEY_free(ds); EVP_PKEY_free(d_g); EVP_PKEY_free(g_d); EVP_PKEY_free(dp_g); EVP_PKEY_free(gp_d);
        }
        EVP_PKEY_free(g); EVP_PKEY_free(s); EVP_PKEY_free(s2); EVP_PKEY_free(pub); EVP_PKEY_free(dup); EVP_PKEY_free(pdup);
    }
    static const struct { const char *name; size_t ct, ss; } H[] = {{"SecP384r1MLKEM1024", 97 + 1568, 80}};
    for (int i = 0; i < N(H); i++) {
        OSSL_PARAM sp[2] = {OCT(P_SEED, seed, 64), END};
        EVP_PKEY *g = keygen(G, H[i].name, NULL);
        CHECK(kem_pass(G, g, G, g, H[i].ct, H[i].ss) && !keygen(G, H[i].name, sp) && !fromdata(G, H[i].name, EVP_PKEY_KEYPAIR, sp), "%s: encapsulate and decapsulate; no key import", H[i].name);
        if (v35) {
            EVP_PKEY *d = keygen(D, H[i].name, NULL), *k[2] = {EVP_PKEY_new(), EVP_PKEY_new()};
            unsigned char *enc = NULL;
            int ok = 1;
            for (int j = 0; j < 2; j++) { /* the peer's share, as libssl sets it */
                EVP_PKEY *from = j ? g : d;
                OSSL_LIB_CTX *to = j ? D : G;
                EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(to, H[i].name, NULL);
                size_t l = EVP_PKEY_get1_encoded_public_key(from, &enc);
                EVP_PKEY_free(k[j]);
                k[j] = NULL;
                ok = ok && l && c && EVP_PKEY_paramgen_init(c) == 1 && EVP_PKEY_paramgen(c, &k[j]) == 1
                     && EVP_PKEY_set1_encoded_public_key(k[j], enc, l) == 1 && kem_pass(to, k[j], j ? G : D, from, H[i].ct, H[i].ss);
                if (ok && !j) ok = EVP_PKEY_set1_encoded_public_key(k[j], enc, l) != 1; /* a set key stays */
                EVP_PKEY_CTX_free(c);
                OPENSSL_free(enc);
                enc = NULL;
            }
            CHECK(ok && same_size(g, d), "%s: shares pass both ways with the default provider", H[i].name);
            EVP_PKEY_free(d); EVP_PKEY_free(k[0]); EVP_PKEY_free(k[1]);
        }
        EVP_PKEY_free(g);
    }
    CHECK(!keygen(G, "ML-KEM-512", NULL) && !EVP_KEM_fetch(G, "ML-KEM-512", NULL) && !keygen(G, "X25519MLKEM768", NULL) && !keygen(G, "SecP256r1MLKEM768", NULL),
          "refused: ML-KEM-512, X25519MLKEM768, SecP256r1MLKEM768");
}

/* signed by key in L */
static X509 *self_signed(OSSL_LIB_CTX *L, EVP_PKEY *key, const char *md) {
    X509 *x = X509_new_ex(L, NULL);
    EVP_MD_CTX *m = EVP_MD_CTX_new();
    X509_set_version(x, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(x), 1);
    X509_gmtime_adj(X509_getm_notBefore(x), -3600);
    X509_gmtime_adj(X509_getm_notAfter(x), 86400);
    X509_NAME *nm = X509_NAME_new();
    X509_NAME_add_entry_by_txt(nm, "CN", MBSTRING_ASC, (const unsigned char *)"gofips-curves", -1, -1, 0);
    X509_set_subject_name(x, nm);
    X509_set_issuer_name(x, nm);
    X509_NAME_free(nm);
    int ok = key && X509_set_pubkey(x, key) == 1 && EVP_DigestSignInit_ex(m, NULL, md, L, NULL, key, NULL) == 1 && X509_sign_ctx(x, m) > 0;
    EVP_MD_CTX_free(m);
    if (!ok) { X509_free(x); return NULL; }
    return x;
}

static int x509_verifies(OSSL_LIB_CTX *L, X509 *x, EVP_PKEY *k) {
    unsigned char *der = NULL;
    int n = x ? i2d_X509(x, &der) : 0;
    const unsigned char *p = der;
    X509 *y = X509_new_ex(L, NULL);
    int ok = n > 0 && d2i_X509(&y, &p, n) && X509_verify(y, k) == 1;
    X509_free(y);
    OPENSSL_free(der);
    return ok;
}

static void case_x509(void) {
    static const struct { const char *type, *curve, *md; } c[] = {
        {"EC", "P-224", "SHA224"}, {"EC", "P-521", "SHA512"}, {"EC", "P-256", "SHA3-256"}, {"EC", "P-521", "SHA3-512"}, {"ED25519", NULL, NULL}};
    for (int i = 0; i < N(c); i++) {
        /* OpenSSL 3.0 has no signature OIDs for ECDSA with SHA-3 */
        if (!v32 && c[i].md && !strncmp(c[i].md, "SHA3", 4)) continue;
        EVP_PKEY *g = c[i].curve ? EVP_PKEY_Q_keygen(G, NULL, "EC", c[i].curve) : keygen(G, "ED25519", NULL), *d = priv_in(D, g);
        X509 *xg = self_signed(G, g, c[i].md), *xd = self_signed(D, d, c[i].md);
        CHECK(x509_verifies(D, xg, d), "x509 %s %s %s: a certificate signed in gofips verifies in the default provider", c[i].type, c[i].curve ? c[i].curve : "", c[i].md ? c[i].md : "");
        CHECK(x509_verifies(G, xd, g), "x509 %s %s %s: a default-provider certificate verifies in gofips", c[i].type, c[i].curve ? c[i].curve : "", c[i].md ? c[i].md : "");
        X509_free(xg); X509_free(xd);
        EVP_PKEY_free(g); EVP_PKEY_free(d);
    }
}

static int accept_chain(int ok, X509_STORE_CTX *c) { (void)ok; (void)c; return 1; }

/* server: 0 no, 1 yes, 2 yes and it requires a client certificate */
static SSL_CTX *tls_ctx(OSSL_LIB_CTX *L, int server, int ver, const char *groups, EVP_PKEY *key, X509 *cert, const char *sigalgs) {
    SSL_CTX *c = SSL_CTX_new_ex(L, NULL, server ? TLS_server_method() : TLS_client_method());
    int ok = c && SSL_CTX_set_min_proto_version(c, ver) == 1 && SSL_CTX_set_max_proto_version(c, ver) == 1
             && (!groups || SSL_CTX_set1_groups_list(c, groups) == 1) && (!sigalgs || SSL_CTX_set1_sigalgs_list(c, sigalgs) == 1);
    if (ok && key) {
        EVP_PKEY *k = priv_in(L, key);
        unsigned char *der = NULL;
        int n = i2d_X509(cert, &der);
        ok = SSL_CTX_use_certificate_ASN1(c, n, der) == 1 && k && SSL_CTX_use_PrivateKey(c, k) == 1 && SSL_CTX_check_private_key(c) == 1;
        OPENSSL_free(der);
        EVP_PKEY_free(k);
    }
    if (ok && server != 1) {
        SSL_CTX_set_verify(c, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, accept_chain); /* the CertificateVerify signature is still checked */
    }
    if (!ok) { SSL_CTX_free(c); return NULL; }
    return c;
}

/* one handshake and an echo; the group as SSL_get_negotiated_group gives it,
 * the id alone for one without a NID; -1 on failure, -2 without a context.
 * With sigtype, the client also authenticates with the certificate, and
 * sigtype gets the signature type when both sides used the same. */
static int handshake(OSSL_LIB_CTX *CL, OSSL_LIB_CTX *SV, int ver, const char *cgroups, const char *sgroups, EVP_PKEY *key, X509 *cert, const char *sigalgs, int *sigtype) {
    SSL_CTX *sc = tls_ctx(SV, sigtype ? 2 : 1, ver, sgroups, key, cert, sigalgs),
            *cc = tls_ctx(CL, 0, ver, cgroups, sigtype ? key : NULL, sigtype ? cert : NULL, sigalgs);
    int group = -2;
    if (sc && cc) {
        SSL *s = SSL_new(sc), *c = SSL_new(cc);
        BIO *b1, *b2;
        char buf[8] = "";
        BIO_new_bio_pair(&b1, 1 << 16, &b2, 1 << 16);
        SSL_set_bio(c, b1, b1);
        SSL_set_bio(s, b2, b2);
        SSL_set_connect_state(c);
        SSL_set_accept_state(s);
        for (int i = 0; i < 20 && !(SSL_is_init_finished(c) && SSL_is_init_finished(s)); i++) { SSL_do_handshake(c); SSL_do_handshake(s); }
        group = SSL_is_init_finished(c) && SSL_is_init_finished(s) && SSL_write(c, "ping", 4) == 4 && SSL_read(s, buf, sizeof buf) == 4
                && SSL_write(s, buf, 4) == 4 && SSL_read(c, buf, sizeof buf) == 4 ? (int)SSL_get_negotiated_group(s) : -1;
        if (group > 0 && group & 0x1000000) group &= 0xffff;
        int st = 0;
        if (sigtype && (group <= 0 || SSL_get_peer_signature_type_nid(c, sigtype) != 1 || SSL_get_peer_signature_type_nid(s, &st) != 1 || st != *sigtype)) *sigtype = 0;
        SSL_free(s); SSL_free(c);
    }
    SSL_CTX_free(sc); SSL_CTX_free(cc);
    return group;
}

static void case_tls(void) {
    static const struct { const char *name; int want, tls12, dflt35; const char *op; } g[] = {
        {"secp256r1", NID_X9_62_prime256v1, 1, 0, "ecdh"}, {"secp384r1", NID_secp384r1, 1, 0, "ecdh"}, {"secp521r1", NID_secp521r1, 1, 0, "ecdh"},
        {"MLKEM768", 0x0201, 0, 1, "kem"}, {"MLKEM1024", 0x0202, 0, 1, "kem"},
        {"SecP384r1MLKEM1024", 0x11ED, 0, 1, "kem"}};
    static const char *role[] = {"default client -> gofips server", "gofips client -> default server", "gofips client -> gofips server"};
    /* RSA: with an EC certificate a TLS 1.2 client must offer its curve too */
    EVP_PKEY *k = EVP_PKEY_Q_keygen(D, NULL, "RSA", (size_t)2048);
    X509 *x = self_signed(D, k, "SHA2-256");
    for (int r = 0; r < 3; r++) {
        OSSL_LIB_CTX *CL = r ? G : D, *SV = r == 1 ? D : G;
        for (int i = 0; i < N(g); i++) {
            if (g[i].dflt35 && !v35 && r < 2) continue;
            long o = ops(g[i].op);
            CHECK(handshake(CL, SV, TLS1_3_VERSION, g[i].name, g[i].name, k, x, NULL, NULL) == g[i].want && ops(g[i].op) > o, "tls1.3 %s: %s", role[r], g[i].name);
            if (g[i].tls12)
                CHECK(handshake(CL, SV, TLS1_2_VERSION, g[i].name, g[i].name, k, x, NULL, NULL) == g[i].want, "tls1.2 %s: %s", role[r], g[i].name);
        }
        for (int v = 0; v < 2; v++) {
            int ver = v ? TLS1_2_VERSION : TLS1_3_VERSION;
            CHECK(handshake(CL, SV, ver, NULL, NULL, k, x, NULL, NULL) == NID_X9_62_prime256v1, "tls1.%d %s: default group lists negotiate P-256", v ? 2 : 3, role[r]);
            CHECK(handshake(CL, SV, ver, NULL, "secp384r1", k, x, NULL, NULL) == NID_secp384r1
                  && handshake(CL, SV, ver, "secp384r1", NULL, k, x, NULL, NULL) == NID_secp384r1, "tls1.%d %s: a P-384-only peer gets P-384", v ? 2 : 3, role[r]);
        }
    }
    CHECK(handshake(G, G, TLS1_3_VERSION, "X25519", NULL, k, x, NULL, NULL) == -2 && handshake(G, G, TLS1_3_VERSION, "X25519MLKEM768", NULL, k, x, NULL, NULL) == -2
          && handshake(G, G, TLS1_3_VERSION, "secp224r1", NULL, k, x, NULL, NULL) == -2, "refused: groups X25519, X25519MLKEM768, secp224r1");
    X509_free(x);
    EVP_PKEY_free(k);
    static const struct { const char *curve, *sigalg; int nid; } cert[] = {
        {"P-521", "ecdsa_secp521r1_sha512", EVP_PKEY_EC}, {NULL, "ed25519", NID_ED25519}};
    for (int i = 0; i < N(cert); i++) {
        k = cert[i].curve ? EVP_PKEY_Q_keygen(D, NULL, "EC", cert[i].curve) : keygen(D, "ED25519", NULL);
        x = self_signed(D, k, cert[i].curve ? "SHA2-512" : NULL);
        for (int r = 0; r < 3; r++) for (int v = 0; v < 2; v++) {
            int nid = 0;
            CHECK(handshake(r ? G : D, r == 1 ? D : G, v ? TLS1_2_VERSION : TLS1_3_VERSION, "secp256r1:secp521r1", "secp256r1:secp521r1", k, x, NULL, &nid) > 0 && nid == cert[i].nid,
                  "tls1.%d %s: %s certificates on both sides", v ? 2 : 3, role[r], cert[i].sigalg);
        }
        X509_free(x);
        EVP_PKEY_free(k);
    }
}

int main(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "usage: %s <dir containing gofips.so>\n", argv[0]); return 2; }
    unsigned long v = OpenSSL_version_num();
    v32 = v >= 0x30200000UL; v34 = v >= 0x30400000UL; v35 = v >= 0x30500000UL;
    D = OSSL_LIB_CTX_new();
    G = OSSL_LIB_CTX_new();
    if (!OSSL_PROVIDER_load(D, "default")) { printf("default provider failed to load\n"); return 2; }
    OSSL_PROVIDER_set_default_search_path(G, argv[1]);
    GP = OSSL_PROVIDER_load(G, "gofips");
    if (!GP || !OSSL_PROVIDER_load(G, "base")) { printf("gofips/base provider failed to load\n"); return 2; }
    case_ec();
    case_det();
    case_ed25519();
    case_squeeze();
    case_mlkem();
    case_x509();
    case_tls();
    if (fails) printf("CURVESMLKEM: %d FAILURES (%d checks)\n", fails, checks);
    else printf("CURVESMLKEM: ALL PASS (%d checks)\n", checks);
    return fails ? 1 : 0;
}

/* approved_coverage.c: checks approved-algorithms.txt, the list of every
 * algorithm the module is validated for, against what gofips registers.
 *
 * Build:  cc -o approved_coverage approved_coverage.c $(pkg-config --cflags --libs openssl)
 * Run:    GODEBUG=fips140=on ./approved_coverage <dir containing gofips.so> approved-algorithms.txt
 */
#include <stdio.h>
#include <string.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/provider.h>

static OSSL_LIB_CTX *G;
static int fails, yes, no;

#define OPS(X) X("digest", EVP_MD) X("cipher", EVP_CIPHER) X("mac", EVP_MAC) X("kdf", EVP_KDF) X("rand", EVP_RAND) \
    X("keymgmt", EVP_KEYMGMT) X("keyexch", EVP_KEYEXCH) X("signature", EVP_SIGNATURE) X("kem", EVP_KEM) X("asymcipher", EVP_ASYM_CIPHER)

static int fetchable(const char *op, const char *name) {
#define X(label, T) if (!strcmp(op, label)) { T *m = T##_fetch(G, name, "fips=yes"); int r = m != NULL; T##_free(m); return r; }
    OPS(X)
#undef X
    printf("FAIL: unknown operation %s\n", op);
    fails++;
    return -1;
}

static struct { char op[16], name[48]; int served; } rows[256];
static int nrows;

/* SP 5247 Table 6; the file must have one row for each */
static const char *const TABLE6[] = {
    "AES-CBC", "AES-CMAC", "AES-CTR", "AES-GCM", "Counter DRBG", "cSHAKE-128", "cSHAKE-256", "Deterministic ECDSA SigGen",
    "ECDSA KeyGen", "ECDSA KeyVer", "ECDSA SigGen", "ECDSA SigVer", "EDDSA KeyGen", "EDDSA KeyVer", "EDDSA SigGen",
    "EDDSA SigVer", "HMAC DRBG", "HMAC-SHA2-224", "HMAC-SHA2-256", "HMAC-SHA2-384", "HMAC-SHA2-512", "HMAC-SHA2-512/224",
    "HMAC-SHA2-512/256", "HMAC-SHA3-224", "HMAC-SHA3-256", "HMAC-SHA3-384", "HMAC-SHA3-512", "KAS-ECC-SSC", "KDA HKDF",
    "KDA OneStepNoCounter", "KDF SP800-108", "KDF SSH", "KTS-IFC", "ML-KEM EncapDecap", "ML-KEM KeyGen", "PBKDF", "RSA KeyGen",
    "RSA SigGen", "RSA SigVer", "SHA2-224", "SHA2-256", "SHA2-384", "SHA2-512", "SHA2-512/224", "SHA2-512/256", "SHA3-224",
    "SHA3-256", "SHA3-384", "SHA3-512", "SHAKE-128", "SHAKE-256", "TLS v1.2 KDF", "TLS v1.3 KDF",
};
#define NTABLE6 (sizeof TABLE6 / sizeof *TABLE6)
static int seen[NTABLE6];

static char *trim(char *s) {
    while (*s == ' ') s++;
    for (char *e = s + strlen(s); e > s && (e[-1] == ' ' || e[-1] == '\n'); ) *--e = 0;
    return s;
}

/* everything the provider offers with fips=yes must be named by a "yes" row */

static int offered;
static void check_named(int named) { if (named) offered++; }
#define X(label, T) static void all_##T(T *m, void *arg) { \
    int named = 0; (void)arg; \
    const char *n = T##_get0_name(m); \
    if (n == NULL || !fetchable(label, n)) return; \
    for (int i = 0; i < nrows; i++) named |= rows[i].served && !strcmp(rows[i].op, label) && T##_is_a(m, rows[i].name); \
    if (!named) { printf("FAIL: %s:%s is offered with fips=yes and no row names it\n", label, n); fails++; } \
    check_named(named); }
OPS(X)
#undef X

int main(int argc, char **argv) {
    char line[512];
    FILE *f = argc > 2 ? fopen(argv[2], "r") : NULL;
    if (!f) { fprintf(stderr, "usage: %s <dir containing gofips.so> approved-algorithms.txt\n", argv[0]); return 2; }
    G = OSSL_LIB_CTX_new();
    OSSL_PROVIDER_set_default_search_path(G, argv[1]);
    if (!OSSL_PROVIDER_load(G, "gofips")) { printf("FAIL: gofips failed to load\n"); return 1; }
    while (fgets(line, sizeof line, f)) {
        char *col[4], *p = line;
        if (*line == '#' || *line == '\n') continue;
        for (int i = 0; i < 4; i++) { col[i] = p ? strsep(&p, "|") : ""; col[i] = trim(col[i]); }
        int served = !strcmp(col[1], "yes");
        size_t k = 0;
        while (k < NTABLE6 && strcmp(TABLE6[k], col[0])) k++;
        if (k == NTABLE6 || seen[k]++) { printf("FAIL: %s is repeated or not in Table 6\n", col[0]); fails++; }
        if ((!served && strcmp(col[1], "no")) || (!served && !*col[3]) || (served && !*col[2])) {
            printf("FAIL: malformed row: %s\n", col[0]); fails++; continue;
        }
        served ? yes++ : no++;
        for (char *names = col[2], *n; (n = strsep(&names, ",")) != NULL; ) {
            char *op = trim(n), *name = strchr(op, ':');
            if (!name) continue;
            *name++ = 0;
            if (fetchable(op, name) != served) {
                printf("FAIL: %s: %s:%s is %s with fips=yes\n", col[0], op, name, served ? "not served" : "served, and the row says it is not,");
                fails++;
            }
            if (nrows == 256) { printf("FAIL: too many rows\n"); return 1; }
            snprintf(rows[nrows].op, sizeof rows[0].op, "%s", op);
            snprintf(rows[nrows].name, sizeof rows[0].name, "%s", name);
            rows[nrows++].served = served;
        }
        printf("%-30s %-4s %s\n", col[0], col[1], col[3]);
    }
    fclose(f);
#define X(label, T) T##_do_all_provided(G, all_##T, NULL);
    OPS(X)
#undef X
    for (size_t k = 0; k < NTABLE6; k++)
        if (!seen[k]) { printf("FAIL: no row for %s\n", TABLE6[k]); fails++; }
    if (offered < 20) { printf("FAIL: only %d offered algorithms\n", offered); fails++; }
    if (fails) printf("COVERAGE: %d FAILURES\n", fails);
    else printf("COVERAGE: ALL PASS (%d algorithms: %d served, %d explained)\n", yes + no, yes, no);
    return fails != 0;
}

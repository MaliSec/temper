/* evp_bench.c: small and large EVP operations with the default provider and
 * with gofips, on 1 and 4 threads. Prints a table; checks nothing.
 *
 * Build:  cc -O2 -o evp_bench evp_bench.c $(pkg-config --cflags --libs openssl) -lpthread
 * Run:    GODEBUG=fips140=on ./evp_bench <dir containing gofips.so>
 */
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <openssl/evp.h>
#include <openssl/provider.h>

enum { SHA256, GCM, CTR, OPS };
static const char *names[OPS] = {"SHA-256", "AES-256-GCM encrypt", "AES-256-CTR decrypt"};
static const int sizes[] = {16, 256, 4096, 65536};
#define SIZES 4

static EVP_MD *md;
static EVP_CIPHER *gcm, *ctr;
static int op, len;
static atomic_int stop, failed;
static const unsigned char key[32] = "k";
static unsigned char in[65536];

/* One message with a new context, as an application's one-shot call. */
static int message(long n, unsigned char *out) {
    unsigned char iv[16] = {0}, tag[16];
    unsigned ml;
    int l, ok;
    if (op == SHA256) return EVP_Digest(in, len, out, &ml, md, NULL) == 1;
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    memcpy(iv, &n, sizeof n);
    if (op == GCM)
        ok = EVP_EncryptInit_ex(c, gcm, NULL, key, iv) == 1 && EVP_EncryptUpdate(c, out, &l, in, len) == 1
             && EVP_EncryptFinal_ex(c, out + l, &l) == 1 && EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_AEAD_GET_TAG, 16, tag) == 1;
    else
        ok = EVP_DecryptInit_ex(c, ctr, NULL, key, iv) == 1 && EVP_DecryptUpdate(c, out, &l, in, len) == 1;
    EVP_CIPHER_CTX_free(c);
    return ok;
}

static void *worker(void *count) {
    unsigned char out[65536 + 64];
    long n = 0;
    for (; !stop; n++)
        if (!message(n, out)) { failed = 1; break; }
    *(long *)count = n;
    return NULL;
}

static double per_second(int threads) {
    pthread_t t[4];
    long n[4], sum = 0;
    struct timespec a, b;
    stop = 0;
    clock_gettime(CLOCK_MONOTONIC, &a);
    for (int i = 0; i < threads; i++) pthread_create(&t[i], NULL, worker, &n[i]);
    usleep(400000);
    stop = 1;
    for (int i = 0; i < threads; i++) { pthread_join(t[i], NULL); sum += n[i]; }
    clock_gettime(CLOCK_MONOTONIC, &b);
    return sum / ((b.tv_sec - a.tv_sec) + (b.tv_nsec - a.tv_nsec) / 1e9);
}

int main(int argc, char **argv) {
    static double r[2][OPS][SIZES][2];
    if (argc < 2) return 2;
    for (int g = 0; g < 2; g++) {
        OSSL_LIB_CTX *L = OSSL_LIB_CTX_new();
        if (g) OSSL_PROVIDER_set_default_search_path(L, argv[1]);
        if (!OSSL_PROVIDER_load(L, g ? "gofips" : "default")) { printf("FAIL: provider load\n"); return 1; }
        md = EVP_MD_fetch(L, "SHA2-256", NULL);
        gcm = EVP_CIPHER_fetch(L, "AES-256-GCM", NULL);
        ctr = EVP_CIPHER_fetch(L, "AES-256-CTR", NULL);
        if (!md || !gcm || !ctr) { printf("FAIL: fetch\n"); return 1; }
        for (op = 0; op < OPS; op++)
            for (int i = 0; i < SIZES; i++) {
                len = sizes[i];
                r[g][op][i][0] = per_second(1);
                r[g][op][i][1] = per_second(4);
            }
    }
    printf("%-20s %6s %12s %12s %8s %8s\n", "", "bytes", "default us", "gofips us", "ratio", "ratio 4T");
    for (op = 0; op < OPS; op++)
        for (int i = 0; i < SIZES; i++)
            printf("%-20s %6d %12.2f %12.2f %8.1f %8.1f\n", names[op], sizes[i], 1e6 / r[0][op][i][0], 1e6 / r[1][op][i][0],
                   r[0][op][i][0] / r[1][op][i][0], r[0][op][i][1] / r[1][op][i][1]);
    return failed;
}

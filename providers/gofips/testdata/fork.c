/* fork.c: the provider in forked children.
 *
 * usage: fork <module dir> <seconds of load per child> [rounds]
 * With rounds, only the forks from a busy multi-threaded parent run.
 *
 * The parent makes keys and starts operations, then forks. Every child
 * checks what fork.go promises and then works for a while: a Go runtime
 * inherited through fork() hangs once it needs one of its other threads. */
#include <execinfo.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/provider.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define NKEYS 3
static const char *key_name[NKEYS] = {"EC P-256", "RSA 2048", "Ed25519"};
static EVP_PKEY *key[NKEYS];
static EVP_MD_CTX *digest, *sha3, *signing;
static EVP_MAC_CTX *mac;
static EVP_CIPHER_CTX *gcm, *ctr, *fresh_gcm;
static unsigned char want_digest[32], want_sha3[32], want_mac[32], msg[70000], k32[32], iv[16];
static volatile int stop;
static int failures;

#define CHECK(name, cond) do { if (!(cond)) { failures++; printf("  FAIL %s (pid %d)\n", name, (int)getpid()); ERR_print_errors_fp(stdout); } } while (0)

static int sign_verify(EVP_PKEY *k, int is_ed) {
    unsigned char sig[1024];
    size_t n = sizeof sig;
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    const char *md = is_ed ? NULL : "SHA2-256";
    int ok = EVP_DigestSignInit_ex(c, NULL, md, NULL, NULL, k, NULL) == 1 && EVP_DigestSign(c, sig, &n, msg, 100) == 1;
    EVP_MD_CTX_reset(c);
    ok = ok && EVP_DigestVerifyInit_ex(c, NULL, md, NULL, NULL, k, NULL) == 1 && EVP_DigestVerify(c, sig, n, msg, 100) == 1;
    EVP_MD_CTX_free(c);
    return ok;
}

static int encrypt(EVP_CIPHER_CTX *c) {
    unsigned char out[64];
    int n;
    return EVP_EncryptUpdate(c, out, &n, msg, 32) == 1;
}

static long load(int seconds) {
    static __thread unsigned char out[64];
    time_t end = time(NULL) + seconds;
    long n = 0;
    while (time(NULL) < end && !stop) {
        unsigned int l;
        EVP_PKEY *k = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
        if (k == NULL || !sign_verify(k, 0)) return -1;
        EVP_PKEY_free(k);
        if (EVP_Digest(msg, sizeof msg, out, &l, EVP_sha256(), NULL) != 1) return -1;
        n++;
    }
    return n;
}
/* Two threads work, and two make and free private keys: a child must not get
 * a key that was half wiped when the parent forked. */
static void *worker(void *a) {
    if (a == NULL) load(3600);
    else while (!stop) EVP_PKEY_free(EVP_PKEY_dup(key[1]));
    return NULL;
}

static void on_hang(int sig) {
    void *f[40];
    (void)sig;
    backtrace_symbols_fd(f, backtrace(f, 40), 1);
    _exit(9);
}

static void checks(int child) {
    unsigned char out[64], tag[16];
    unsigned int n;
    size_t m;
    int i, l;
    for (i = 0; i < NKEYS; i++) CHECK(key_name[i], sign_verify(key[i], i == 2));
    CHECK("SHA-256 in progress", EVP_DigestUpdate(digest, "end", 3) == 1 && EVP_DigestFinal_ex(digest, out, &n) == 1 && !memcmp(out, want_digest, 32));
    CHECK("SHA3-256 in progress", EVP_DigestUpdate(sha3, "end", 3) == 1 && EVP_DigestFinal_ex(sha3, out, &n) == 1 && !memcmp(out, want_sha3, 32));
    m = sizeof out;
    CHECK("signature in progress", EVP_DigestSignUpdate(signing, "end", 3) == 1 && EVP_DigestSignFinal(signing, NULL, &m) == 1);
    CHECK("HMAC with its key kept", EVP_MAC_init(mac, NULL, 0, NULL) == 1 && EVP_MAC_update(mac, msg, 100) == 1 && EVP_MAC_final(mac, out, &m, sizeof out) == 1 && !memcmp(out, want_mac, 32));
    if (!child) return;
    CHECK("keyed GCM refused", !encrypt(gcm));
    CHECK("keyed GCM refused with a new IV", !(EVP_EncryptInit_ex2(gcm, NULL, NULL, iv, NULL) == 1 && encrypt(gcm)));
    CHECK("unkeyed final refused", EVP_CIPHER_CTX_ctrl(gcm, EVP_CTRL_AEAD_GET_TAG, 16, tag) != 1 || EVP_EncryptFinal_ex(gcm, out, &l) != 1);
    CHECK("keyed CTR refused", !encrypt(ctr));
    ERR_clear_error();
    CHECK("GCM with a new key", EVP_EncryptInit_ex2(gcm, NULL, k32, iv, NULL) == 1 && encrypt(gcm));
    CHECK("CTR with a new key", EVP_EncryptInit_ex2(ctr, NULL, k32, iv, NULL) == 1 && encrypt(ctr));
    CHECK("GCM context not used before", EVP_EncryptInit_ex2(fresh_gcm, NULL, k32, iv, NULL) == 1 && encrypt(fresh_gcm));
}

static void setup(void) {
    unsigned int n;
    size_t m;
    unsigned char out[32];
    OSSL_PARAM p[2] = {OSSL_PARAM_construct_utf8_string("digest", "SHA2-256", 0), OSSL_PARAM_construct_end()};
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    EVP_MAC *hm = EVP_MAC_fetch(NULL, "HMAC", NULL);
    EVP_CIPHER *g = EVP_CIPHER_fetch(NULL, "AES-256-GCM", NULL), *r = EVP_CIPHER_fetch(NULL, "AES-256-CTR", NULL);
    memset(msg, 7, sizeof msg);
    memset(k32, 3, sizeof k32);
    key[0] = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    key[1] = EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t)2048);
    {
        EVP_PKEY_CTX *e = EVP_PKEY_CTX_new_from_name(NULL, "ED25519", NULL);
        CHECK("setup Ed25519", EVP_PKEY_keygen_init(e) == 1 && EVP_PKEY_generate(e, &key[2]) == 1);
        EVP_PKEY_CTX_free(e);
    }
    for (int i = 0; i < NKEYS; i++) CHECK(key_name[i], sign_verify(key[i], i == 2));
    /* Every algorithm is fetched before the threads start. OpenSSL takes a
     * lock at a first fetch, and a fork while another thread holds it leaves
     * the child waiting, with any provider. */
    digest = EVP_MD_CTX_new(); sha3 = EVP_MD_CTX_new(); signing = EVP_MD_CTX_new();
    CHECK("setup digests", EVP_DigestInit_ex(digest, EVP_sha256(), NULL) == 1 && EVP_DigestUpdate(digest, msg, sizeof msg) == 1 &&
          EVP_DigestInit_ex(sha3, EVP_sha3_256(), NULL) == 1 && EVP_DigestUpdate(sha3, msg, 1000) == 1);
    EVP_MD_CTX_copy_ex(c, digest); EVP_DigestUpdate(c, "end", 3); EVP_DigestFinal_ex(c, want_digest, &n);
    EVP_MD_CTX_copy_ex(c, sha3); EVP_DigestUpdate(c, "end", 3); EVP_DigestFinal_ex(c, want_sha3, &n);
    CHECK("setup signing", EVP_DigestSignInit_ex(signing, NULL, "SHA2-256", NULL, NULL, key[0], NULL) == 1 && EVP_DigestSignUpdate(signing, msg, 100) == 1);
    mac = EVP_MAC_CTX_new(hm);
    CHECK("setup MAC", EVP_MAC_init(mac, k32, 32, p) == 1 && EVP_MAC_update(mac, msg, 100) == 1 && EVP_MAC_final(mac, want_mac, &m, 32) == 1);
    CHECK("setup MAC again", EVP_MAC_init(mac, NULL, 0, NULL) == 1);
    gcm = EVP_CIPHER_CTX_new(); ctr = EVP_CIPHER_CTX_new(); fresh_gcm = EVP_CIPHER_CTX_new();
    CHECK("setup ciphers", EVP_EncryptInit_ex2(gcm, g, k32, iv, NULL) == 1 && encrypt(gcm) && EVP_EncryptInit_ex2(ctr, r, k32, iv, NULL) == 1 && encrypt(ctr) && EVP_EncryptInit_ex2(fresh_gcm, g, NULL, NULL, NULL) == 1);
    (void)out;
    EVP_MD_CTX_free(c);
}

/* wait_all returns how many children failed or hung. */
static int wait_all(pid_t *p, int n, int seconds, const char *what) {
    time_t end = time(NULL) + seconds;
    int i, bad = 0, hung = 0, st, left = n;
    while (left && time(NULL) < end) {
        for (i = 0; i < n; i++)
            if (p[i] && waitpid(p[i], &st, WNOHANG) == p[i]) { p[i] = 0; left--; bad += st != 0; }
        usleep(20000);
    }
    for (i = 0; i < n; i++)
        if (p[i]) { hung++; kill(p[i], SIGUSR1); usleep(300000); kill(p[i], SIGKILL); waitpid(p[i], &st, 0); }
    printf("%-34s %d of %d ok, %d failed, %d hung\n", what, n - bad - hung, n, bad, hung);
    return bad + hung;
}

/* Threads that hold provider locks, or fork inside a provider callback, while
 * the parent forks. */
static EVP_RAND_CTX *shared_rand;
static void *rand_worker(void *a) {
    unsigned char out[32];
    while (!stop) if (EVP_RAND_generate(shared_rand, out, sizeof out, 0, 0, NULL, 0) != 1) { failures++; break; }
    return a;
}
static int fork_in_export(const OSSL_PARAM p[], void *arg) {
    pid_t c = fork();
    int st = -1;
    (void)p;
    if (c == 0) _exit(!sign_verify(key[0], 0));
    waitpid(c, &st, 0);
    if (st != 0) (*(int *)arg)++;
    return 1;
}
static void *export_worker(void *a) {
    int bad = 0;
    while (!stop) if (EVP_PKEY_export(key[1], EVP_PKEY_KEYPAIR, fork_in_export, &bad) != 1) bad++;
    failures += bad;
    return a;
}
static void on_alarm(int sig) {
    static const char m[] = "the parent hangs in fork()\nFORK TEST FAILED\n";
    (void)sig;
    (void)!write(1, m, sizeof m - 1);
    _exit(3);
}
static int locks(int rounds) {
    struct sigaction sa = {.sa_handler = on_alarm, .sa_flags = SA_ONSTACK};
    EVP_RAND *m = EVP_RAND_fetch(NULL, "CTR-DRBG", NULL);
    pthread_t t[5];
    pid_t p;
    int i, st, bad = 0;
    shared_rand = EVP_RAND_CTX_new(m, NULL);
    CHECK("setup shared RAND", shared_rand && EVP_RAND_instantiate(shared_rand, 0, 0, NULL, 0, NULL) == 1);
    sigaction(SIGALRM, &sa, NULL);
    alarm(60);
    for (i = 0; i < 5; i++) pthread_create(&t[i], NULL, i < 4 ? rand_worker : export_worker, NULL);
    for (i = 0; i < rounds; i++) {
        if ((p = fork()) == 0) _exit(0);
        waitpid(p, &st, 0);
        bad += st != 0;
    }
    stop = 1;
    for (i = 0; i < 5; i++) pthread_join(t[i], NULL);
    stop = 0;
    alarm(0);
    printf("%-34s %d forks, %d failed\n", "forked while locks are held", rounds, bad + failures);
    return bad;
}

/* Handlers registered before gofips is loaded run between its save and the
 * fork, and in the child before its own handler. */
static int handlers_on;
static EVP_PKEY *swapped;
static void host_prepare(void) {
    if (!handlers_on) return;
    EVP_PKEY_free(swapped);
    swapped = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
}
static void host_child(void) {
    if (handlers_on) CHECK("a child handler of the host", swapped && sign_verify(swapped, 0));
}
static int handlers(void) {
    pid_t p;
    handlers_on = 1;
    swapped = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    if ((p = fork()) == 0) {
        handlers_on = 0;
        CHECK("a key made while forking", sign_verify(swapped, 0));
        checks(1);
        _exit(failures != 0);
    }
    handlers_on = 0;
    return wait_all(&p, 1, 15, "forked with handlers of the host");
}

int main(int argc, char **argv) {
    int secs = argc > 2 ? atoi(argv[2]) : 5, bad = 0, i, fd[2];
    unsigned char r[9][16];
    pid_t p[8];
    pthread_t t[4];
    struct timespec a, b;
    double ms = 0;
    setvbuf(stdout, NULL, _IONBF, 0);
    {
        void *f[1];
        struct sigaction sa = {.sa_handler = on_hang, .sa_flags = SA_ONSTACK};
        backtrace(f, 1); /* loads libgcc now, not in the handler */
        sigaction(SIGUSR1, &sa, NULL);
    }
    pthread_atfork(host_prepare, NULL, host_child);
    OSSL_PROVIDER_set_default_search_path(NULL, argv[1]);
    if (!OSSL_PROVIDER_load(NULL, "gofips")) return 2;
    setup();
    if (argc > 3) goto threads;

    pipe(fd);
    for (i = 0; i < 8; i++) {
        clock_gettime(CLOCK_MONOTONIC, &a);
        if ((p[i] = fork()) == 0) {
            clock_gettime(CLOCK_MONOTONIC, &a);
            RAND_bytes(r[0], 16);
            clock_gettime(CLOCK_MONOTONIC, &b);
            write(fd[1], r[0], 16);
            if (i == 0) printf("first call in a child: %.1f ms\n", (b.tv_sec - a.tv_sec) * 1e3 + (b.tv_nsec - a.tv_nsec) / 1e6);
            checks(1);
            CHECK("load", load(secs) > 0);
            _exit(failures != 0);
        }
        clock_gettime(CLOCK_MONOTONIC, &b);
        ms += (b.tv_sec - a.tv_sec) * 1e3 + (b.tv_nsec - a.tv_nsec) / 1e6;
    }
    printf("fork() in the parent: %.1f ms on average\n", ms / 8);
    bad += wait_all(p, 8, secs + 15, "children");
    RAND_bytes(r[8], 16);
    for (i = 0; i < 8 && !bad; i++) read(fd[0], r[i], 16);
    for (i = 0; i < 9 && !bad; i++) for (int j = 0; j < i; j++) if (!memcmp(r[i], r[j], 16)) { printf("FAIL equal random output\n"); bad++; }

    if ((p[0] = fork()) == 0) { /* a child that forks, before and after its first call */
        if ((p[0] = fork()) == 0) { checks(1); if (load(2) <= 0) failures++; _exit(failures != 0); }
        if (load(1) <= 0) failures++;
        if ((p[1] = fork()) == 0) {
            if ((p[2] = fork()) == 0) { checks(1); if (load(2) <= 0) failures++; _exit(failures != 0); }
            checks(1); if (load(2) <= 0) failures++;
            waitpid(p[2], &i, 0); _exit(failures != 0 || i != 0);
        }
        checks(1);
        _exit(wait_all(p, 2, 15, "grandchildren") != 0 || failures);
    }
    bad += wait_all(p, 1, 25, "child that forks");
    bad += handlers();
    bad += locks(150);

threads:
    for (i = 0; i < 4; i++) pthread_create(&t[i], NULL, worker, i % 2 ? t : NULL);
    for (int round = 0; round < (argc > 3 ? atoi(argv[3]) : 6); round++) {
        for (i = 0; i < 8; i++) if ((p[i] = fork()) == 0) { checks(1); if (load(1) <= 0) failures++; _exit(failures != 0); }
        bad += wait_all(p, 8, 20, "forked while 4 threads work");
    }
    stop = 1;
    for (i = 0; i < 4; i++) pthread_join(t[i], NULL);
    stop = 0;
    checks(0);
    printf(bad || failures ? "FORK TEST FAILED\n" : "FORK TEST PASSED\n");
    return bad || failures;
}

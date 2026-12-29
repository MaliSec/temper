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
#include <errno.h>
#include <sys/time.h>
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
    int bad = 0;
    if (a == NULL) bad = load(3600) < 0;
    else while (!stop && !bad) {
        EVP_PKEY *k = EVP_PKEY_dup(key[1]);
        bad = k == NULL;
        EVP_PKEY_free(k);
    }
    __atomic_fetch_add(&failures, bad, __ATOMIC_RELAXED);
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
    for (i = 0; i < n; i++)
        if (p[i] < 0) { p[i] = 0; left--; bad++; } /* fork() failed */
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
    while (!stop) if (EVP_RAND_generate(shared_rand, out, sizeof out, 0, 0, NULL, 0) != 1) { __atomic_fetch_add(&failures, 1, __ATOMIC_RELAXED); break; }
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
    __atomic_fetch_add(&failures, bad, __ATOMIC_RELAXED);
    return a;
}
static void on_alarm(int sig) {
    static const char m[] = "the parent hangs in fork()\nFORK TEST FAILED\n";
    (void)sig;
    (void)!write(1, m, sizeof m - 1);
    _exit(3);
}
static int locks(int rounds) {
    EVP_RAND *m = EVP_RAND_fetch(NULL, "CTR-DRBG", NULL);
    pthread_t t[5];
    pid_t p;
    int i, st, bad = 0;
    shared_rand = EVP_RAND_CTX_new(m, NULL);
    CHECK("setup shared RAND", shared_rand && EVP_RAND_instantiate(shared_rand, 0, 0, NULL, 0, NULL) == 1);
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

/* A child whose first call into the provider overlaps a fork by another of its
 * threads. */
static const char *dir;
static pthread_barrier_t both;
static void *first_call(void *a) {
    unsigned char out[16];
    pthread_barrier_wait(&both);
    if (RAND_bytes(out, 16) != 1) __atomic_fetch_add(&failures, 1, __ATOMIC_RELAXED);
    return a;
}
static int overlap(void) {
    pid_t p[8], c;
    pthread_t t;
    int i, st;
    for (i = 0; i < 8; i++) {
        if ((p[i] = fork()) != 0) continue;
        pthread_barrier_init(&both, NULL, 2);
        pthread_create(&t, NULL, first_call, NULL);
        pthread_barrier_wait(&both);
        usleep((useconds_t)i * 2500);
        if ((c = fork()) == 0) { CHECK("a key in the grandchild", sign_verify(key[0], 0)); if (load(1) <= 0) failures++; _exit(failures != 0); }
        waitpid(c, &st, 0);
        pthread_join(t, NULL);
        CHECK("a key after the overlap", sign_verify(key[0], 0));
        if (i == 0) { /* a child that loads the provider again, and forks */
            OSSL_LIB_CTX *x = OSSL_LIB_CTX_new();
            OSSL_PROVIDER_set_default_search_path(x, dir);
            CHECK("the provider loaded again", OSSL_PROVIDER_load(x, "gofips") != NULL);
            if ((c = fork()) == 0) _exit(!sign_verify(key[0], 0) || load(1) <= 0);
            waitpid(c, &st, 0);
        }
        _exit(failures != 0 || st != 0);
    }
    return wait_all(p, 8, 15, "forked during a first call");
}

/* Children share the library's copy: none of them may change it. */
static int copy_is_sealed(void) {
    char path[64], to[64];
    int fd, seen = 0, bad = 0;
    for (fd = 0; fd < 256; fd++) {
        ssize_t n;
        snprintf(path, sizeof path, "/proc/self/fd/%d", fd);
        n = readlink(path, to, sizeof to - 1);
        if (n < 0) continue;
        to[n] = 0;
        if (strncmp(to, "/memfd:gofips", 13) != 0) continue;
        seen++;
        if (pwrite(fd, "x", 1, 1 << 20) >= 0 || ftruncate(fd, 0) == 0) bad++;
    }
    printf("%-34s %d found, %d can be changed\n", "copies of the library (1 expected)", seen, bad);
    return bad || seen != 1;
}

/* Handlers registered before gofips is loaded run between its save and the
 * fork, and in the child before its own handler. */
static enum { NONE, SWAP_KEY, LOCK, CHILD_FORKS, CHILD_THREAD } host;
static EVP_PKEY *swapped;
static pthread_mutex_t host_lock = PTHREAD_MUTEX_INITIALIZER;
static _Atomic int held, go_on;
static void *sign_once(void *a) { CHECK("a thread of a child handler", sign_verify(key[0], 0)); return a; }
static void host_prepare(void) {
    if (host == LOCK) {
        while (!held) usleep(100);
        go_on = 1; /* gofips has saved by now */
        pthread_mutex_lock(&host_lock);
    }
    if (host != SWAP_KEY) return;
    EVP_PKEY_free(swapped);
    swapped = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
}
static void host_parent(void) {
    if (host != LOCK) return;
    go_on = 0;
    pthread_mutex_unlock(&host_lock);
}
static void host_child(void) {
    int was = host, st = 0;
    pthread_t t;
    pid_t p;
    host_parent();
    host = NONE;
    if (was == SWAP_KEY) CHECK("a child handler of the host", swapped && sign_verify(swapped, 0));
    if (was == CHILD_THREAD || was == LOCK) { pthread_create(&t, NULL, sign_once, NULL); pthread_join(t, NULL); }
    if (was == CHILD_FORKS) {
        if ((p = fork()) == 0) _exit(!sign_verify(key[0], 0));
        waitpid(p, &st, 0);
        CHECK("a fork in a child handler", st == 0);
    }
}
/* This thread holds the lock from before the save, and then waits at the gate
 * until that times out. A child must not finish the digest from the older
 * state. */
static EVP_MD_CTX *counted;
static size_t count;
static int counted_ok(void) {
    unsigned char got[32], want[32];
    if (EVP_DigestFinal_ex(counted, got, NULL) != 1) return 1;
    return EVP_Digest(msg, count, want, NULL, EVP_sha256(), NULL) == 1 && !memcmp(got, want, 32);
}
static void *lock_worker(void *a) {
    while (!stop) {
        pthread_mutex_lock(&host_lock);
        held = 1;
        while (!go_on && !stop) usleep(100);
        if (EVP_DigestUpdate(counted, msg, 5000) == 1) count += 5000;
        else __atomic_fetch_add(&failures, 1, __ATOMIC_RELAXED);
        if (!sign_verify(key[0], 0)) __atomic_fetch_add(&failures, 1, __ATOMIC_RELAXED);
        held = 0;
        pthread_mutex_unlock(&host_lock);
        while (go_on && !stop) usleep(100);
    }
    return a;
}
static int handlers(void) {
    static const char *name[] = {"", "host handler: new key", "host handler: lock", "host handler: child forks", "host handler: child thread"};
    int bad = 0, i, h;
    pthread_t t;
    pid_t p[6];
    swapped = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    counted = EVP_MD_CTX_new();
    CHECK("setup counted digest", EVP_DigestInit_ex(counted, EVP_sha256(), NULL) == 1);
    for (h = SWAP_KEY; h <= CHILD_THREAD; h++) {
        alarm(60);
        if (h == LOCK) pthread_create(&t, NULL, lock_worker, NULL);
        host = h;
        for (i = 0; i < 6; i++)
            if ((p[i] = fork()) == 0) {
                if (h == SWAP_KEY) CHECK("a key made while forking", sign_verify(swapped, 0));
                if (h == LOCK) {
                    CHECK("a digest that went on", counted_ok());
                    CHECK("a key", sign_verify(key[1], 0));
                    CHECK("load", load(1) > 0);
                } else {
                    checks(1);
                }
                _exit(failures != 0);
            }
        host = NONE;
        stop = 1;
        if (h == LOCK) pthread_join(t, NULL);
        stop = 0;
        bad += wait_all(p, 6, 15, name[h]);
    }
    alarm(0);
    return bad;
}

/* A signal handler that forks while this thread, or one of Go's, is inside the
 * provider. The loop does not use malloc: glibc's fork() waits for its lock. */
static volatile int handler_forks, handler_bad;
static void fork_in_handler(int sig) {
    int e = errno, st = -1;
    pid_t p = fork();
    (void)sig;
    if (p == 0) _exit(0);
    waitpid(p, &st, 0);
    handler_forks++;
    handler_bad += st != 0;
    errno = e;
}
static int signal_forks(int seconds) {
    struct sigaction sa = {.sa_handler = fork_in_handler, .sa_flags = SA_ONSTACK | SA_RESTART};
    struct itimerval on = {{0, 5000}, {0, 5000}}, off = {{0, 0}, {0, 0}};
    time_t end = time(NULL) + seconds;
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    CHECK("setup digest", EVP_DigestInit_ex(c, EVP_sha256(), NULL) == 1);
    alarm(60);
    sigaction(SIGPROF, &sa, NULL);
    setitimer(ITIMER_PROF, &on, NULL);
    while (time(NULL) < end) if (EVP_DigestUpdate(c, msg, 4000) != 1) { handler_bad++; break; }
    setitimer(ITIMER_PROF, &off, NULL);
    alarm(0);
    EVP_MD_CTX_free(c);
    printf("%-34s %d forks, %d failed\n", "forked in a signal handler", handler_forks, handler_bad);
    return handler_bad || !handler_forks;
}

/* A child whose only thread ends with pthread_exit. */
static void *fork_and_exit(void *a) {
    int st = -1;
    pid_t p = fork();
    if (p == 0) { alarm(5); pthread_exit(NULL); }
    waitpid(p, &st, 0);
    *(int *)a += st != 0;
    return NULL;
}
static int thread_exits(int rounds) {
    pthread_t t, w[2];
    int i, bad = 0;
    for (i = 0; i < 2; i++) pthread_create(&w[i], NULL, worker, i ? w : NULL);
    for (i = 0; i < rounds && bad < 3; i++) { pthread_create(&t, NULL, fork_and_exit, &bad); pthread_join(t, NULL); }
    stop = 1;
    for (i = 0; i < 2; i++) pthread_join(w[i], NULL);
    stop = 0;
    printf("%-34s %d forks, %d failed\n", "a child that ends its thread", i ? rounds : 0, bad);
    return bad;
}

/* The library file is replaced while a child runs: its children do not need it. */
static int replaced(void) {
    char from[4096], to[4096];
    pid_t p, c;
    int st = -1;
    snprintf(from, sizeof from, "%s/gofips.so", dir);
    snprintf(to, sizeof to, "%s/gofips.so.moved", dir);
    if ((p = fork()) == 0) {
        CHECK("a key before the file is gone", sign_verify(key[0], 0));
        if (rename(from, to) != 0) { printf("%-34s skipped: read-only folder\n", "the library file is gone"); _exit(failures != 0); }
        if ((c = fork()) == 0) _exit(!sign_verify(key[0], 0));
        waitpid(c, &st, 0);
        rename(to, from);
        _exit(failures != 0 || st != 0);
    }
    return wait_all(&p, 1, 10, "the library file is gone");
}

static void *idle(void *a) { while (!stop) usleep(10000); return a; }

/* Children that have not used the provider, and fork. */
static int unused(void) {
    char from[4096], to[4096];
    pid_t p[2], c;
    pthread_t t;
    int st = -1, fd;
    /* A handler of the host starts a thread in the grandchild. */
    if ((p[0] = fork()) == 0) {
        host = CHILD_THREAD;
        if ((c = fork()) == 0) _exit(failures != 0);
        waitpid(c, &st, 0);
        _exit(st != 0);
    }
    /* A daemon with threads has closed every descriptor, the library file is
     * gone, and the grandchild does not use the provider. */
    if ((p[1] = fork()) == 0) {
        snprintf(from, sizeof from, "%s/gofips.so", dir);
        snprintf(to, sizeof to, "%s/gofips.so.gone", dir);
        for (fd = 3; fd < 256; fd++) close(fd);
        if (rename(from, to) != 0) _exit(0); /* read-only folder */
        pthread_create(&t, NULL, idle, NULL);
        if ((c = fork()) == 0) _exit(0);
        waitpid(c, &st, 0);
        rename(to, from);
        _exit(st != 0);
    }
    return wait_all(p, 2, 10, "children that do not use it fork");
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
        sa.sa_handler = on_alarm;
        sigaction(SIGALRM, &sa, NULL);
    }
    pthread_atfork(host_prepare, host_parent, host_child);
    dir = argv[1];
    OSSL_PROVIDER_set_default_search_path(NULL, dir);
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
    bad += overlap();
    bad += signal_forks(5);
    bad += thread_exits(300);
    bad += replaced();
    bad += unused();
    if ((p[0] = fork()) == 0) _exit(copy_is_sealed());
    bad += wait_all(p, 1, 5, "sealed copy");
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

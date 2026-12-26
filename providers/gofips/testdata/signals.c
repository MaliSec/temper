/* signals.c: gofips in a host that uses signals.
 *
 * usage: signals <module dir> <seconds>
 *
 *   1. A host that waits for SIGURG through signalfd gets every one.
 *   2. A handler installed after gofips loaded does not damage Go's stacks,
 *      whether the signal reaches the host's thread or one of Go's. Run it
 *      with onstack.so preloaded: without it, this crashes within seconds.
 *      GOGC=5 keeps Go's threads busy. */
#define _GNU_SOURCE
#include <openssl/evp.h>
#include <openssl/provider.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/signalfd.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static volatile long handled;
static void handler(int sig) { (void)sig; __atomic_add_fetch(&handled, 1, __ATOMIC_RELAXED); }

static unsigned char data[1 << 20], out[64];
static unsigned int outlen;
static int hash(size_t n) { return EVP_Digest(data, n, out, &outlen, EVP_sha256(), NULL); }

static int wakeups(void) {
    sigset_t urg;
    struct signalfd_siginfo info;
    int i, n = 0, fd;
    sigemptyset(&urg);
    sigaddset(&urg, SIGURG);
    fd = signalfd(-1, &urg, SFD_NONBLOCK);
    for (i = 0; i < 500; i++) {
        struct pollfd p = {.fd = fd, .events = POLLIN};
        kill(getpid(), SIGURG);
        if (i % 2) hash(sizeof data);
        n += poll(&p, 1, 1000) == 1 && read(fd, &info, sizeof info) == sizeof info;
    }
    printf("SIGURG: %d of %d arrived\n", n, i);
    return n == i;
}

static long storm(int seconds, int block) {
    sigset_t chld;
    pid_t host = getpid(), sender;
    time_t end = time(NULL) + seconds;
    long ops = 0;
    sigemptyset(&chld);
    sigaddset(&chld, SIGCHLD);
    handled = 0;
    if ((sender = vfork()) == 0) {
        char pid[16], secs[16];
        snprintf(pid, sizeof pid, "%d", (int)host);
        snprintf(secs, sizeof secs, "%d", seconds);
        execl("/proc/self/exe", "signals", "send", pid, secs, (char *)NULL);
        _exit(1);
    }
    if (sender < 0) { perror("vfork"); return 0; }
    if (block) sigprocmask(SIG_BLOCK, &chld, NULL);
    while (time(NULL) < end) {
        EVP_PKEY *k = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
        if (k == NULL || !hash(5000)) return 0;
        EVP_PKEY_free(k);
        ops++;
    }
    kill(sender, SIGKILL);
    waitpid(sender, NULL, 0);
    sigprocmask(SIG_UNBLOCK, &chld, NULL);
    printf("SIGCHLD %s: handler ran %ld times during %ld operations\n", block ? "blocked by the host's thread" : "on any thread", handled, ops);
    return handled > 1000 ? ops : 0;
}

int main(int argc, char **argv) {
    struct sigaction a = {.sa_handler = handler, .sa_flags = SA_RESTART};
    sigset_t urg;
    int ok;
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc == 4) { /* the sender */
        time_t end = time(NULL) + atoi(argv[3]);
        while (time(NULL) < end && kill(atoi(argv[2]), SIGCHLD) == 0)
            for (volatile int i = 0; i < 3000; i++) {}
        return 0;
    }
    sigemptyset(&urg);
    sigaddset(&urg, SIGURG);
    sigprocmask(SIG_BLOCK, &urg, NULL);
    OSSL_PROVIDER_set_default_search_path(NULL, argv[1]);
    if (!OSSL_PROVIDER_load(NULL, "gofips") || !hash(10)) { printf("SIGNALS: LOAD FAILED\n"); return 2; }
    ok = wakeups();
    sigaction(SIGCHLD, &a, NULL);
    ok = storm(atoi(argv[2]), 0) > 0 && ok;
    ok = storm(atoi(argv[2]), 1) > 0 && ok;
    printf(ok ? "SIGNALS: ALL PASS\n" : "SIGNALS: FAILED\n");
    return !ok;
}

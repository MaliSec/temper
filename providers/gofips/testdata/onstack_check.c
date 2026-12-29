/* onstack_check.c: handlers get SA_ONSTACK in this image, however they are
 * installed (onstack/onstack.c). */
#define _GNU_SOURCE
#include <signal.h>
#include <stdio.h>

static void handler(int sig) { (void)sig; }

static int flags(int sig) {
    struct sigaction a;
    return sigaction(sig, NULL, &a) == 0 ? a.sa_flags : 0;
}

int main(void) {
    struct sigaction a = {.sa_handler = handler, .sa_flags = SA_RESTART}, old;
    int ok = sigaction(SIGUSR1, &a, NULL) == 0 && (flags(SIGUSR1) & (SA_ONSTACK | SA_RESTART)) == (SA_ONSTACK | SA_RESTART);
    ok = ok && signal(SIGUSR2, handler) == SIG_DFL && (flags(SIGUSR2) & (SA_ONSTACK | SA_RESTART)) == (SA_ONSTACK | SA_RESTART);
    ok = ok && signal(SIGUSR2, SIG_IGN) == handler && signal(SIGUSR2, SIG_DFL) == SIG_IGN;
    ok = ok && sysv_signal(SIGALRM, handler) == SIG_DFL && (flags(SIGALRM) & SA_ONSTACK) && raise(SIGALRM) == 0 && !(sigaction(SIGALRM, NULL, &old)) && old.sa_handler == SIG_DFL;
    ok = ok && siginterrupt(SIGUSR1, 1) == 0 && signal(SIGUSR1, handler) == handler && (flags(SIGUSR1) & (SA_ONSTACK | SA_RESTART)) == SA_ONSTACK;
    ok = ok && siginterrupt(SIGUSR1, 0) == 0 && (flags(SIGUSR1) & (SA_ONSTACK | SA_RESTART)) == (SA_ONSTACK | SA_RESTART);
    ok = ok && sigset(SIGHUP, handler) == SIG_DFL && (flags(SIGHUP) & SA_ONSTACK) && sigset(SIGHUP, SIG_HOLD) == handler && sigset(SIGHUP, SIG_DFL) == SIG_HOLD;
    ok = ok && signal(SIGKILL, handler) == SIG_ERR;
    printf(ok ? "ONSTACK: ALL PASS\n" : "ONSTACK: FAILED\n");
    return !ok;
}

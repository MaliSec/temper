/* Keep the host's signals away from Go's threads.
 *
 * Go's threads take their signal mask from the thread that starts the
 * runtime, in this library's own initializer. Go still leaves a few signals
 * unblocked, SIGCHLD among them, and SIGURG unless the library is linked with
 * asyncpreemptoff=1 (see provider.go): a thread that does not block SIGURG
 * can take the one another thread waits for through signalfd, as PostgreSQL's
 * do. */
#include <pthread.h>
#include <signal.h>

static sigset_t host_mask;

__attribute__((constructor(101))) static void block_signals(void) {
    sigset_t all;
    sigfillset(&all);
    pthread_sigmask(SIG_SETMASK, &all, &host_mask);
}

__attribute__((constructor)) static void restore_signals(void) {
    pthread_sigmask(SIG_SETMASK, &host_mask, NULL);
}

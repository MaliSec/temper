/* onstack.so: every signal handler runs on the alternate signal stack.
 *
 * Go requires SA_ONSTACK on every handler in the process: without it, a
 * handler can run on a goroutine stack of a few KB and overwrite the memory
 * next to it. Few C programs set the flag. The -fips images load this
 * library into every program (/etc/ld.so.preload), and it adds the flag.
 *
 * On a thread without an alternate stack the flag has no effect.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <signal.h>
#include <stddef.h>

typedef int sigaction_fn(int, const struct sigaction *, struct sigaction *);

static sigaction_fn *next;

/* A constructor resolves next, so that a handler can call sigaction. Another
 * library's constructor may come first. */
__attribute__((constructor)) static void resolve(void) {
    if (next == NULL) next = (sigaction_fn *)dlsym(RTLD_NEXT, "sigaction");
}

int sigaction(int sig, const struct sigaction *act, struct sigaction *old) {
    struct sigaction a;
    resolve();
    if (next == NULL) {
        errno = ENOSYS;
        return -1;
    }
    if (act != NULL && act->sa_handler != SIG_DFL && act->sa_handler != SIG_IGN) {
        a = *act;
        a.sa_flags |= SA_ONSTACK;
        act = &a;
    }
    return next(sig, act, old);
}

/* glibc's signal functions call its sigaction directly. */
static sighandler_t install(int sig, sighandler_t handler, int flags) {
    struct sigaction a = {.sa_handler = handler, .sa_flags = flags}, old;
    if (handler == SIG_ERR) {
        errno = EINVAL;
        return SIG_ERR;
    }
    sigemptyset(&a.sa_mask);
    if (!(flags & SA_NODEFER)) sigaddset(&a.sa_mask, sig);
    return sigaction(sig, &a, &old) < 0 ? SIG_ERR : old.sa_handler;
}

/* siginterrupt decides whether signal() asks for SA_RESTART. */
static char interrupts[NSIG];

int siginterrupt(int sig, int interrupt) {
    struct sigaction a;
    if (sigaction(sig, NULL, &a) < 0) return -1;
    interrupts[sig] = interrupt != 0;
    if (interrupt) a.sa_flags &= ~SA_RESTART;
    else a.sa_flags |= SA_RESTART;
    return sigaction(sig, &a, NULL);
}

sighandler_t signal(int sig, sighandler_t handler) {
    return install(sig, handler, sig > 0 && sig < NSIG && interrupts[sig] ? 0 : SA_RESTART);
}
sighandler_t bsd_signal(int sig, sighandler_t handler) { return signal(sig, handler); }
sighandler_t ssignal(int sig, sighandler_t handler) { return signal(sig, handler); }
sighandler_t sysv_signal(int sig, sighandler_t handler) { return install(sig, handler, SA_RESETHAND | SA_NODEFER); }
sighandler_t __sysv_signal(int sig, sighandler_t handler) { return install(sig, handler, SA_RESETHAND | SA_NODEFER); }

sighandler_t sigset(int sig, sighandler_t disp) {
    struct sigaction a = {.sa_handler = disp}, old;
    sigset_t set, was;
    if (disp == SIG_ERR) {
        errno = EINVAL;
        return SIG_ERR;
    }
    sigemptyset(&a.sa_mask);
    sigemptyset(&set);
    if (sigaddset(&set, sig) < 0) return SIG_ERR;
    if (disp == SIG_HOLD) {
        if (sigprocmask(SIG_BLOCK, &set, &was) < 0 || sigaction(sig, NULL, &old) < 0) return SIG_ERR;
    } else if (sigaction(sig, &a, &old) < 0 || sigprocmask(SIG_UNBLOCK, &set, &was) < 0) {
        return SIG_ERR;
    }
    return sigismember(&was, sig) ? SIG_HOLD : old.sa_handler;
}

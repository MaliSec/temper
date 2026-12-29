/* fork() support.
 *
 * A Go runtime does not work in a forked child: only the calling thread
 * exists there, and the runtime waits for its others. So a child gets a
 * second copy of this library, with a runtime of its own:
 *
 *   - before a fork, the parent saves the provider's objects (fork.go);
 *   - the child's first call into Go loads the copy, which rebuilds the
 *     objects under their old handles;
 *   - every call from C into Go passes through crosscall2, which the linker
 *     redirects here (--wrap). In a child it continues in the copy, at the
 *     same offset, so pointers OpenSSL already holds stay valid.
 *
 * No other thread is inside Go from the save until the fork is done, so the
 * saved objects are the ones the child's memory refers to.
 *
 * A child that cannot load the copy aborts at its first call: it would hang
 * otherwise.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/futex.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/sendfile.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#ifndef MFD_NOEXEC_SEAL
#define MFD_NOEXEC_SEAL 0x0008U
#endif

typedef void go_call(void (*fn)(void *), void *args, int n, size_t ctxt);
typedef int adopt_fn(const unsigned char *state, size_t len, const char *path, int image, int depth, int stale);

extern go_call __real_crosscall2;
go_call __wrap_crosscall2;

/* fork.go */
extern unsigned char *gofips_fork_save(size_t *len);
extern int gofips_fork_restore(unsigned char *state, size_t len, int stale);

static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
static char lib_path[PATH_MAX]; /* the file this library was first loaded from */
static int depth;               /* how many copies came before this one */
static int forked;              /* this copy's runtime stayed in the parent */
static go_call *next_call;      /* the entry point of the copy that replaces it */
static intptr_t next_offset;    /* from this copy to that one */
static unsigned char *state;
static size_t state_len;
static int stale; /* the parent went on working after the save */
static int image = -1; /* the library in a memfd, shared by all children */
static struct stat image_id;
static int source = -1; /* the one this copy was loaded from */
static struct stat source_id;

/* The gate. Calls into Go are counted, spread over cache lines so that threads
 * do not slow each other down. A fork closes the gate, waits for the calls
 * that are running, and opens it afterwards. A nested call (Go, an OpenSSL
 * callback, Go again) passes: its outer call is what the fork waits for. So
 * does a thread that holds a lock taken in an earlier call: others may be
 * waiting for that lock inside Go. */
#define GATE_SLOTS 64
static struct {
    unsigned calls;
    char pad[124];
} gate[GATE_SLOTS] __attribute__((aligned(128)));
static unsigned gate_closed;
static unsigned next_slot;
/* Thread-local data is kept small: every copy takes some of the little room
 * glibc has for libraries loaded later. */
static __thread unsigned char my_slot; /* plus 1; 0 until the first call */
static __thread unsigned my_calls;

/* gate_closed. Once the save is done the gate stays closed for the sake of a
 * complete copy only. A handler of the host may then wait for a lock whose
 * owner waits here, so a caller reopens the gate after 200 ms. The save is
 * then out of date: the child gets the keys in it, but no operations. */
enum { OPEN, SAVING, READY, REOPENED, CHANGING };
static pid_t gate_pid; /* the process that closed it */

static void gate_wake(void) { syscall(SYS_futex, &gate_closed, FUTEX_WAKE_PRIVATE, INT_MAX, NULL, NULL, 0); }

static void gate_set(unsigned v) {
    __atomic_store_n(&gate_closed, v, __ATOMIC_SEQ_CST);
    if (v == OPEN) gate_wake();
}

static int is_forked(void) { return __atomic_load_n(&forked, __ATOMIC_ACQUIRE); }

/* In a child: from now on calls go to a copy. Any thread may get here first,
 * if a handler of the host starts one before our handler has run. */
static void become_child(void) {
    while (!is_forked()) {
        unsigned v = __atomic_load_n(&gate_closed, __ATOMIC_SEQ_CST);
        if (v == CHANGING || !__atomic_compare_exchange_n(&gate_closed, &v, CHANGING, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST)) {
            usleep(50);
            continue;
        }
        pthread_mutex_init(&mu, NULL);
        stale = v == REOPENED;
        __atomic_store_n(&forked, 1, __ATOMIC_RELEASE);
        gate_set(OPEN);
    }
}

static void gate_wait(void) {
    struct timespec limit = {0, 200 * 1000 * 1000};
    unsigned v = __atomic_load_n(&gate_closed, __ATOMIC_SEQ_CST);
    if (v == OPEN) return;
    if (gate_pid != getpid()) {
        become_child();
        return;
    }
    if (v == REOPENED) return;
    if (syscall(SYS_futex, &gate_closed, FUTEX_WAIT_PRIVATE, v, &limit, NULL, 0) < 0 && errno == ETIMEDOUT && v == READY &&
        __atomic_compare_exchange_n(&gate_closed, &v, REOPENED, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST))
        gate_wake();
}

static void gate_enter(void) {
    unsigned *calls;
    if (my_calls++ > 0) return;
    if (my_slot == 0) my_slot = (unsigned char)(__atomic_fetch_add(&next_slot, 1, __ATOMIC_RELAXED) % GATE_SLOTS + 1);
    calls = &gate[my_slot - 1].calls;
    for (;;) {
        unsigned v;
        __atomic_fetch_add(calls, 1, __ATOMIC_SEQ_CST);
        v = __atomic_load_n(&gate_closed, __ATOMIC_SEQ_CST);
        if (__builtin_expect(v == OPEN, 1) || (v == REOPENED && gate_pid == getpid())) return;
        __atomic_fetch_sub(calls, 1, __ATOMIC_SEQ_CST);
        gate_wait();
    }
}

static void gate_leave(void) {
    if (--my_calls == 0) __atomic_fetch_sub(&gate[my_slot - 1].calls, 1, __ATOMIC_RELEASE);
}

/* The caller may itself be in a call, if a callback forks. */
static void gate_close(unsigned own) {
    unsigned running;
    gate_pid = getpid();
    gate_set(SAVING);
    for (;;) {
        running = 0;
        for (int i = 0; i < GATE_SLOTS; i++) running += __atomic_load_n(&gate[i].calls, __ATOMIC_SEQ_CST);
        if (running <= own) break;
        usleep(50);
    }
}

/* Called from Go, between a call that takes a lock and the one that drops it. */
void gofips_gate_hold(void) { my_calls++; }
void gofips_gate_release(void) { my_calls--; }

static void drop_state(void) {
    if (state == NULL) return;
    explicit_bzero(state, state_len);
    free(state);
    state = NULL;
    state_len = 0;
}

/* The host may close or reuse descriptors it does not know. */
#define SEALS (F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL)
static int image_ok(int fd, const struct stat *id) {
    struct stat st;
    return fd >= 0 && fstat(fd, &st) == 0 && st.st_dev == id->st_dev && st.st_ino == id->st_ino &&
           (fcntl(fd, F_GET_SEALS) & SEALS) == SEALS;
}

static int open_image(void) {
    struct stat st;
    int in, out;
    if (image_ok(image, &image_id)) return 1;
    image = -1;
    in = image_ok(source, &source_id) ? fcntl(source, F_DUPFD_CLOEXEC, 0) : open(lib_path, O_RDONLY | O_CLOEXEC);
    if (in < 0) return 0;
    /* Every child inherits the descriptor, whatever privileges it drops, so the
     * copy is sealed: nobody can change what a later child loads.
     * Where vm.memfd_noexec is 2 the kernel requires NOEXEC_SEAL, and before
     * Linux 6.3 it does not know the flag. dlopen needs no execute bit. */
    out = memfd_create("gofips", MFD_CLOEXEC | MFD_ALLOW_SEALING | MFD_NOEXEC_SEAL);
    if (out < 0) out = memfd_create("gofips", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    if (out >= 0 && fstat(in, &st) == 0) {
        off_t at = 0; /* not the descriptor's own: other processes share that */
        while (at < st.st_size && sendfile(out, in, &at, (size_t)(st.st_size - at)) > 0) {}
        if (at == st.st_size && fcntl(out, F_ADD_SEALS, SEALS) == 0 && fstat(out, &image_id) == 0) image = out;
    }
    if (out >= 0 && image < 0) close(out);
    close(in);
    return image >= 0;
}

/* Returns NULL, or what went wrong. The caller holds the mutex. */
static const char *try_copy(void) {
    static char path[PATH_MAX]; /* a signal stack may be small */
    Dl_info self, copy;
    void *lib;
    adopt_fn *adopt;
    size_t n;
    int i;

    if (state == NULL) return "the parent's objects were not saved; did a signal handler fork?";
    if (!open_image()) return "cannot copy the library";
    n = (size_t)snprintf(path, sizeof path, "/proc/self/fd/");
    /* dlopen returns a loaded library if the name matches: make it unique. */
    for (i = 0; i < depth && n + 32 < sizeof path; i++, n += 2) memcpy(path + n, "./", 3);
    snprintf(path + n, sizeof path - n, "%d", image);
    lib = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    if (lib == NULL) return dlerror();
    adopt = (adopt_fn *)dlsym(lib, "gofips_fork_adopt");
    if (adopt == NULL || !dladdr((void *)adopt, &copy) || !dladdr((void *)&mu, &self) ||
        copy.dli_fbase == self.dli_fbase)
        return "the copy did not load";
    /* The first page holds the ELF header and the build ID. */
    if (memcmp(copy.dli_fbase, self.dli_fbase, 4096) != 0) return "the library file has changed";
    if (!adopt(state, state_len, lib_path, image, depth + 1, stale)) return "the copy refused to start";
    drop_state();
    next_offset = (intptr_t)copy.dli_fbase - (intptr_t)self.dli_fbase;
    __atomic_store_n(&next_call, (go_call *)((intptr_t)__wrap_crosscall2 + next_offset), __ATOMIC_RELEASE);
    return NULL;
}

static void start_copy(void) {
    const char *why = try_copy();
    if (why == NULL) return;
    dprintf(STDERR_FILENO, "gofips: cannot continue after fork(): %s\n", why);
    abort();
}

/* This thread is inside Go, or changing what this file keeps. A signal handler
 * that forks now gets a child without the parent's objects: they cannot be
 * saved from here. */
static __thread unsigned char busy;

/* Go's own threads, which the host's signals can reach too, always count as
 * busy: only the Go runtime starts threads in this library. */
struct start { void *(*fn)(void *); void *arg; };
static void *go_thread(void *p) {
    struct start s = *(struct start *)p;
    free(p);
    busy = 1;
    return s.fn(s.arg);
}
extern int __real_pthread_create(pthread_t *t, const pthread_attr_t *attr, void *(*fn)(void *), void *arg);
int __wrap_pthread_create(pthread_t *t, const pthread_attr_t *attr, void *(*fn)(void *), void *arg) {
    struct start *s = malloc(sizeof *s);
    int err;
    if (s == NULL) return EAGAIN;
    *s = (struct start){fn, arg};
    err = __real_pthread_create(t, attr, go_thread, s);
    if (err != 0) free(s);
    return err;
}

/* Around a callback of the host, which may fork like any other code. */
int gofips_callback_enter(void) {
    int was = busy;
    busy = 0;
    return was;
}
void gofips_callback_leave(int was) { busy = (unsigned char)was; }

/* Only the first copy registers fork handlers. Each passes the fork on to the
 * copy that replaced it, so a fork sees either no next copy or a finished one.
 * What this copy did for the fork that is under way, in the forking thread: */
enum { NOTHING, SAVED, UNSAVED, LEFT, PASSED_ON };
static __thread unsigned char at_fork;
static __thread unsigned char nested; /* forks by handlers of the host, during that one */
static __thread pid_t fork_parent;
/* SAVED: until the fork, handlers of the host may still call the provider. */
static __thread unsigned char resave, resave_own;
static __thread unsigned resave_calls;

static void before_fork(void);
static void after_fork_parent(void);
static void after_fork_child(void);

static int have_next(void) { return __atomic_load_n(&next_call, __ATOMIC_ACQUIRE) != NULL; }
static void in_next(void (*f)(void)) { ((void (*)(void))((intptr_t)f + next_offset))(); }

static void save_state(void) {
    resave = 0; /* the save is itself a call into Go */
    gate_close(resave_own);
    drop_state();
    state = gofips_fork_save(&state_len);
    gate_set(READY);
    resave_calls = my_calls;
    resave = 1;
}

/* A handler of the host may call the provider before ours has run in the
 * child, or make the first call into it between ours and the fork. */
static void call_during_fork(void) {
    if (fork_parent != getpid()) {
        after_fork_child();
    } else if (at_fork == LEFT) {
        pthread_mutex_lock(&mu);
        if (!have_next()) start_copy();
        pthread_mutex_unlock(&mu);
        at_fork = PASSED_ON;
        in_next(before_fork);
    }
}

void __wrap_crosscall2(void (*fn)(void *), void *args, int n, size_t ctxt) {
    unsigned char was = busy;
    if (__builtin_expect(at_fork != NOTHING, 0)) call_during_fork();
    busy = 1;
    if (__builtin_expect(!is_forked(), 1)) {
        gate_enter();
        if (__builtin_expect(!is_forked(), 1)) {
            __real_crosscall2(fn, args, n, ctxt);
            gate_leave();
            if (__builtin_expect(resave, 0) && my_calls == resave_calls) save_state();
            busy = was;
            return;
        }
        my_calls--;
    }
    if (!have_next()) {
        pthread_mutex_lock(&mu);
        if (!have_next()) start_copy();
        pthread_mutex_unlock(&mu);
    }
    next_call((void (*)(void *))((intptr_t)fn + next_offset), args, n, ctxt);
    busy = was;
}

/* Runs in the copy. */
__attribute__((visibility("default"))) int gofips_fork_adopt(const unsigned char *s, size_t len, const char *path, int from, int d, int old) {
    snprintf(lib_path, sizeof lib_path, "%s", path);
    if (fstat(from, &source_id) == 0) source = from;
    depth = d;
    return gofips_fork_restore((unsigned char *)s, len, old);
}

static int one_thread(void) {
    struct stat st;
    return stat("/proc/self/task", &st) != 0 || st.st_nlink <= 3;
}

static void before_fork(void) {
    unsigned *own;
    if (at_fork != NOTHING) {
        if (fork_parent == getpid()) {
            nested++;
            return;
        }
        after_fork_child(); /* a handler of the host forks before ours has run */
    }
    fork_parent = getpid();
    if (is_forked() && have_next()) {
        at_fork = PASSED_ON;
        in_next(before_fork);
        return;
    }
    if (busy) {
        at_fork = UNSAVED;
        return;
    }
    busy = 1;
    if (is_forked()) {
        pthread_mutex_lock(&mu);
        if (!have_next()) {
            /* Leave it to the child to start a copy, unless another thread
             * could be starting one at the time of the fork. If that fails
             * here, the child may still only want to exec. */
            if (one_thread() || try_copy() != NULL) {
                pthread_mutex_unlock(&mu);
                busy = 0;
                at_fork = LEFT;
                return;
            }
        }
        pthread_mutex_unlock(&mu);
        busy = 0;
        at_fork = PASSED_ON;
        in_next(before_fork);
        return;
    }
    /* A callback that forks is in a call. Another thread's fork must not wait
     * for that call while this one waits for the mutex. */
    own = my_calls > 0 ? &gate[my_slot - 1].calls : NULL;
    if (own) __atomic_fetch_sub(own, 1, __ATOMIC_SEQ_CST);
    pthread_mutex_lock(&mu);
    if (own) __atomic_fetch_add(own, 1, __ATOMIC_SEQ_CST);
    my_calls++; /* the fork's own calls pass the gate */
    resave_own = own != NULL;
    save_state();
    open_image();
    busy = 0;
    at_fork = SAVED;
}

static void after_fork_parent(void) {
    int did = at_fork;
    if (nested > 0) {
        nested--;
        return;
    }
    at_fork = NOTHING;
    if (did == PASSED_ON) in_next(after_fork_parent);
    if (did == SAVED) {
        resave = 0;
        drop_state();
        my_calls--;
        gate_set(OPEN);
    }
    if (did == SAVED) pthread_mutex_unlock(&mu);
}

/* runtime/cgo: ends this thread's tie to the runtime, which would otherwise
 * be called when the thread exits. */
extern void x_cgo_bindm(void *g);

static void after_fork_child(void) {
    int did = at_fork;
    at_fork = nested = 0;
    resave = 0;
    if (did == PASSED_ON) in_next(after_fork_child);
    if (did == UNSAVED) {
        state = NULL; /* maybe half written, by another thread's fork */
        if (is_forked()) pthread_mutex_init(&mu, NULL);
    }
    if (did == SAVED || did == UNSAVED) {
        become_child();
        x_cgo_bindm(NULL);
    }
}

static int register_error;
static void register_handlers(void) { register_error = pthread_atfork(before_fork, after_fork_parent, after_fork_child); }

/* Called by OSSL_provider_init. Returns 0, or an error number. */
int gofips_fork_init(void) {
    static pthread_once_t once = PTHREAD_ONCE_INIT;
    if (depth == 0) pthread_once(&once, register_handlers);
    return register_error;
}

__attribute__((constructor)) static void find_library(void) {
    Dl_info self;
    if (dladdr((void *)&mu, &self) && realpath(self.dli_fname, lib_path) == NULL) lib_path[0] = 0;
}

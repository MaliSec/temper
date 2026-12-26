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
 * A child that cannot load the copy aborts at its first call: it would hang
 * otherwise.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/sendfile.h>
#include <sys/stat.h>
#include <unistd.h>

#ifndef MFD_NOEXEC_SEAL
#define MFD_NOEXEC_SEAL 0x0008U
#endif

typedef void go_call(void (*fn)(void *), void *args, int n, size_t ctxt);
typedef int adopt_fn(const unsigned char *state, size_t len, const char *path, int depth);

extern go_call __real_crosscall2;
go_call __wrap_crosscall2;

/* fork.go */
extern unsigned char *gofips_fork_save(size_t *len);
extern int gofips_fork_restore(unsigned char *state, size_t len);

static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
static char lib_path[PATH_MAX]; /* the file this library was first loaded from */
static int depth;               /* how many copies came before this one */
static int forked;              /* this copy's runtime stayed in the parent */
static go_call *next_call;      /* the entry point of the copy that replaces it */
static intptr_t next_offset;    /* from this copy to that one */
static unsigned char *state;
static size_t state_len;
static int image = -1; /* the library in a memfd, shared by all children */
static struct stat image_id;

static void drop_state(void) {
    if (state == NULL) return;
    explicit_bzero(state, state_len);
    free(state);
    state = NULL;
    state_len = 0;
}

/* The host may close or reuse descriptors it does not know. */
static int image_ok(void) {
    struct stat st;
    return image >= 0 && fstat(image, &st) == 0 && st.st_dev == image_id.st_dev && st.st_ino == image_id.st_ino;
}

static int open_image(void) {
    struct stat st;
    int in, out;
    if (image_ok()) return 1;
    image = -1;
    in = open(lib_path, O_RDONLY | O_CLOEXEC);
    if (in < 0) return 0;
    /* Where vm.memfd_noexec is 2 the kernel requires NOEXEC_SEAL, and before
     * Linux 6.3 it does not know the flag. dlopen needs no execute bit. */
    out = memfd_create("gofips", MFD_CLOEXEC | MFD_NOEXEC_SEAL);
    if (out < 0) out = memfd_create("gofips", MFD_CLOEXEC);
    if (out >= 0 && fstat(in, &st) == 0) {
        off_t left = st.st_size;
        while (left > 0) {
            ssize_t n = sendfile(out, in, NULL, (size_t)left);
            if (n <= 0) break;
            left -= n;
        }
        if (left == 0 && fstat(out, &image_id) == 0) image = out;
    }
    if (out >= 0 && image < 0) close(out);
    close(in);
    return image >= 0;
}

static void fail(const char *why) {
    dprintf(STDERR_FILENO, "gofips: cannot continue after fork(): %s\n", why);
    abort();
}

static void start_copy(void) {
    char path[PATH_MAX] = "/proc/self/fd/";
    Dl_info self, copy;
    void *lib;
    adopt_fn *adopt;
    size_t n = strlen(path);
    int i;

    if (!open_image()) fail("cannot copy the library");
    /* dlopen returns a loaded library if the name matches: make it unique. */
    for (i = 0; i < depth && n + 32 < sizeof path; i++, n += 2) memcpy(path + n, "./", 3);
    snprintf(path + n, sizeof path - n, "%d", image);
    lib = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    if (lib == NULL) fail(dlerror());
    adopt = (adopt_fn *)dlsym(lib, "gofips_fork_adopt");
    if (adopt == NULL || !dladdr((void *)adopt, &copy) || !dladdr((void *)&mu, &self) ||
        copy.dli_fbase == self.dli_fbase)
        fail("the copy did not load");
    /* The first page holds the ELF header and the build ID. */
    if (memcmp(copy.dli_fbase, self.dli_fbase, 4096) != 0) fail("the library file has changed");
    if (!adopt(state, state_len, lib_path, depth + 1)) fail("the copy refused to start");
    drop_state();
    next_offset = (intptr_t)copy.dli_fbase - (intptr_t)self.dli_fbase;
    __atomic_store_n(&next_call, (go_call *)((intptr_t)__wrap_crosscall2 + next_offset), __ATOMIC_RELEASE);
}

void __wrap_crosscall2(void (*fn)(void *), void *args, int n, size_t ctxt) {
    if (__builtin_expect(!forked, 1)) {
        __real_crosscall2(fn, args, n, ctxt);
        return;
    }
    if (__atomic_load_n(&next_call, __ATOMIC_ACQUIRE) == NULL) {
        pthread_mutex_lock(&mu);
        if (next_call == NULL) start_copy();
        pthread_mutex_unlock(&mu);
    }
    next_call((void (*)(void *))((intptr_t)fn + next_offset), args, n, ctxt);
}

/* Runs in the copy. */
__attribute__((visibility("default"))) int gofips_fork_adopt(const unsigned char *s, size_t len, const char *path, int d) {
    snprintf(lib_path, sizeof lib_path, "%s", path);
    depth = d;
    return gofips_fork_restore((unsigned char *)s, len);
}

static void before_fork(void) {
    pthread_mutex_lock(&mu);
    if (forked) return; /* the copy has a handler of its own */
    state = gofips_fork_save(&state_len);
    open_image();
}

static void after_fork_parent(void) {
    if (!forked) drop_state();
    pthread_mutex_unlock(&mu);
}

static void after_fork_child(void) {
    forked = 1;
    pthread_mutex_init(&mu, NULL);
}

__attribute__((constructor)) static void fork_init(void) {
    Dl_info self;
    if (dladdr((void *)&mu, &self) && realpath(self.dli_fname, lib_path) == NULL) lib_path[0] = 0;
    pthread_atfork(before_fork, after_fork_parent, after_fork_child);
}

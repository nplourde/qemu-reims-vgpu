/*
 * The stack a Darwin process starts with.
 *
 * This is bsd/kern/kern_exec.c:exec_copyout_strings() and the caller that
 * follows it, reproduced for one address size. Two things here look
 * over-specified and are not: the order of the pointer arrays, and the fact
 * that the pointer to the mach_header is written by the *caller* of
 * exec_copyout_strings, only for an image that has a dylinker. Both are what
 * dyld reads back, and dyld is the first program this gets run on.
 *
 * The strings themselves may be in any order -- the pointer arrays name each
 * one by address, and neither XNU nor dyld walks the string area looking for
 * a NUL -- so they are laid down in the order they are easiest to read here.
 */

#include "qemu/osdep.h"
#include "qemu/error-report.h"
#include "exec/mmap-lock.h"
#include "qemu.h"
#include "macho.h"
#include "stack.h"
#include "qemu/guest-random.h"

/* bsd/arm/vmparam.h: USRSTACK64, the top of the user stack. Not a round
 * number, and it is where the strings end: the argument area is written down
 * from here with no padding above it. */
#define DARWIN_USRSTACK64     0x16FE00000ULL

/* RLIMIT_STACK as macOS ships it. The limit and the allocation are the same
 * size for a default stack: kern_exec.c says the guard page for a default
 * stack comes from vm_initial_limit_stack, so user_stack_alloc_size does not
 * carry an extra page either. */
#define DARWIN_STACK_SIZE     (64 * MiB)

/* commpage_text64_location, which is what the pfz= string carries: the
 * read-only alias, not the data page. dyld's _mach_init reads the same
 * region before anything else runs (FINDINGS 78), so this constant and the
 * commpage have to be changed together. */
#define DARWIN_COMMPAGE_TEXT  0xFFFFF4000ULL

/* The number of apple strings is bounded by the list below; this is the array
 * that holds their pointers, not a limit the guest can hit. */
#define DARWIN_APPLE_MAX      16

void darwin_executable_key(const char *exec_path, char *buf, size_t len)
{
    /* kern_exec.c's EXECUTABLE_KEY: the string the third descriptor points at
     * is not the path, it is this key with the path after it. This path is relative to the guest root
     * even when argv[0] includes the host sysroot. */
    g_snprintf(buf, len, "executable_path=%s", exec_path);
}

static int strvec_count(char *const *v)
{
    int n = 0;

    while (v && v[n]) {
        n++;
    }
    return n;
}

/*
 * The apple strings, in the order exec_add_apple_strings() adds them, with
 * the ones this emulator has no answer for left out rather than invented:
 * executable_cdhash= and executable_boothash= need a code signature we do
 * not check, executable_file= and dyld_file= need a real fsid, and
 * dyld_flags= is only added when posix_spawn was asked for flags.
 *
 * Values are random where XNU's are random (read_random), from the host's
 * getrandom() via qemu_guest_getrandom. A guest that hashes any of them into
 * its own ASLR gets a different answer every run here too, which is the
 * behaviour being asked for.
 */
static int darwin_apple_strings(const DarwinImage *im, uint64_t user_stack,
                                uint64_t user_stack_size,
                                uint64_t user_stack_alloc,
                                uint64_t user_stack_alloc_size,
                                const char *exec_path,
                                const char **apple)
{
    static char pfz[32];
    static char guard[40];
    static char entropy[64];
    static char munge[32];
    static char main_stack[96];
    uint64_t r[4];
    int n = 0;

    /* Four separate values, because four different libraries read them: libc's
     * guard, two words for libmalloc, one for libplatform. read_random() is a
     * distinct call at every one of the three sites in XNU, so they are
     * distinct here too rather than four views of two words. */
    if (qemu_guest_getrandom(r, sizeof(r), NULL) != 0) {
        return -1;
    }

    /* exec_add_apple_strings() begins with pfz=, and the value is the commpage
     * text location: this is how a binary tells the kernel where the commpage
     * is without a syscall. */
    g_snprintf(pfz, sizeof(pfz), "pfz=0x%" PRIx64, (uint64_t)DARWIN_COMMPAGE_TEXT);
    apple[n++] = pfz;

    /* The nano allocator: XNU engages it for UIAPP only, and the flag is what
     * tells libmalloc. Always engaging it matches every other platform, and it
     * is the flag libc looks for by name. */

    /* GUARD_VALUES is 1: libc has an eight element array for guard values and
     * fills in one, so one 64-bit value is the whole string. */
    g_snprintf(guard, sizeof(guard), "stack_guard=0x%" PRIx64, r[0]);
    apple[n++] = guard;

    /* ENTROPY_VALUES is 2. */
    g_snprintf(entropy, sizeof(entropy), "malloc_entropy=0x%" PRIx64 ",0x%" PRIx64,
               r[1], r[2]);
    apple[n++] = entropy;

    /* PTR_MUNGE_VALUES is 1: libplatform's pointer obfuscation seed. */
    g_snprintf(munge, sizeof(munge), "ptr_munge=0x%" PRIx64, r[3]);
    apple[n++] = munge;

    /* MAIN_STACK_VALUES is 4, and it is (stack top, limit, allocation,
     * allocation size). libpthread adds the guard page back itself, which is
     * why the limit here excludes it. */
    g_snprintf(main_stack, sizeof(main_stack),
               "main_stack=0x%" PRIx64 ",0x%" PRIx64 ",0x%" PRIx64 ",0x%" PRIx64,
               user_stack, user_stack_size, user_stack_alloc,
               user_stack_alloc_size);
    apple[n++] = main_stack;

    /* arm64e_abi= is added on macOS whatever the main image is: kern_exec.c
     * appends "all" when arm64e_preview_abi is on the boot args and "os"
     * otherwise, and "os" is the answer here because the keys the guest gets
     * are the ones it would get from the OS. The companion string,
     * ptrauth_disabled=1, is for an arm64e image running on a CPU without
     * pointer authentication, which -cpu max is not. */
    static const char abi[] = "arm64e_abi=os";

    apple[n++] = abi;

    return n;
}

int darwin_stack_build(const DarwinImage *im, char *const *argv,
                       char *const *envp, const char *exec_path,
                       uint64_t *sp_out, int *applec_out, const char **why)
{
    uint64_t top = DARWIN_USRSTACK64;
    uint64_t base = top - DARWIN_STACK_SIZE;
    const char *apple[DARWIN_APPLE_MAX];
    uint64_t string_size, ptr_area_size, str_area, sp, p, strp, ptrp;
    uint64_t argc_slot;
    char exec_key[PATH_MAX + 32];
    size_t len;
    int i, argc = strvec_count(argv), envc = strvec_count(envp);
    int applec;
    void *p_map;

    *why = NULL;

    applec = darwin_apple_strings(im, top, DARWIN_STACK_SIZE, base,
                                  DARWIN_STACK_SIZE, exec_path, apple);
    if (applec < 0) {
        *why = "the host has no random bytes for stack_guard= and malloc_entropy=";
        return -1;
    }

    /* The string area: argv, envp, the executable path, and the apple strings,
     * each NUL terminated, the whole thing padded to a pointer so that
     * kern_exec.c's "ip_strspace % ptr_size" invariant holds. */
    string_size = 0;
    for (i = 0; i < argc; i++) {
        string_size += strlen(argv[i]) + 1;
    }
    for (i = 0; i < envc; i++) {
        string_size += strlen(envp[i]) + 1;
    }
    darwin_executable_key(exec_path, exec_key, sizeof(exec_key));
    string_size += strlen(exec_key) + 1;
    for (i = 0; i < applec; i++) {
        string_size += strlen(apple[i]) + 1;
    }
    string_size = ROUND_UP(string_size, 8);

    /* One pointer for each string, plus the three that terminate argv, envp
     * and apple. XNU's applec counts the executable path, which is why its
     * +3 has room for a fourth NULL: the path is the entry before the apple
     * strings and has no terminator of its own (kern_exec.c's third
     * descriptor is { count = 1, null_term = FALSE }). */
    ptr_area_size = (argc + envc + applec + 1 + 3) * 8;

    /* Map the stack. The page below the allocation stays unmapped: XNU's guard
     * for a default stack comes from the map's limit rather than a PROT_NONE
     * page, and a page of our own is the same promise by other means. */
    p_map = mmap(g2h_untagged(base), DARWIN_STACK_SIZE + TARGET_PAGE_SIZE,
                 PROT_READ | PROT_WRITE,
                 MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    if (p_map == MAP_FAILED) {
        *why = "could not map the guest stack";
        return -1;
    }
    if (mprotect(g2h_untagged(base), TARGET_PAGE_SIZE, PROT_NONE) != 0) {
        *why = "could not guard the guest stack";
        return -1;
    }
    mmap_lock();
    page_set_flags(base, base + TARGET_PAGE_SIZE - 1, 0, PAGE_VALID);
    page_set_flags(base + TARGET_PAGE_SIZE, top - 1,
                   PAGE_READ | PAGE_WRITE | PAGE_VALID,
                   PAGE_READ | PAGE_WRITE | PAGE_VALID);
    mmap_unlock();

    str_area = top - string_size;
    sp = str_area - ptr_area_size;     /* the pointer area, XNU's ptr_area */
    /* Direct entries have no dyld prologue to align SP. Put any padding
     * above the pointer array so argc and argv remain contiguous. */
    if (!darwin_image_has_dylinker(im)) {
        sp = ROUND_DOWN(sp - 8, 16) + 8;
    }
    argc_slot = sp - 8;               /* kern_exec.c: "the location of argc" */
    p = argc_slot;
    if (darwin_image_has_dylinker(im)) {
        /* And for an image with a dylinker only, the caller of
         * exec_copyout_strings steps down one more pointer and writes the
         * header address there: ap = thread_adjuserstack(thread, -8),
         * copyoutptr(load_result.mach_header, ap, 8). So sp is that address,
         * and dyld's x0 names the header, not argc. */
        p -= 8;
    }

    /* The pointer area is the low half: exec_copyout_strings subtracts the
     * strings first and the pointers after, so the strings sit above the
     * array that names them. argc, then the header, are below the array. */
    strp = str_area;
    ptrp = sp;
    for (i = 0; i < argc; i++) {
        len = strlen(argv[i]) + 1;
        memcpy(g2h_untagged(strp), argv[i], len);
        stq_le_p(g2h_untagged(ptrp), strp);
        strp += len;
        ptrp += 8;
    }
    stq_le_p(g2h_untagged(ptrp), 0);
    ptrp += 8;
    for (i = 0; i < envc; i++) {
        len = strlen(envp[i]) + 1;
        memcpy(g2h_untagged(strp), envp[i], len);
        stq_le_p(g2h_untagged(ptrp), strp);
        strp += len;
        ptrp += 8;
    }
    stq_le_p(g2h_untagged(ptrp), 0);
    ptrp += 8;
    /* The executable path: one entry, and no NUL pointer after it, because
     * XNU's third descriptor is { count = 1, null_term = FALSE }. */
    len = strlen(exec_key) + 1;
    memcpy(g2h_untagged(strp), exec_key, len);
    stq_le_p(g2h_untagged(ptrp), strp);
    ptrp += 8;
    strp += len;
    for (i = 0; i < applec; i++) {
        len = strlen(apple[i]) + 1;
        memcpy(g2h_untagged(strp), apple[i], len);
        stq_le_p(g2h_untagged(ptrp), strp);
        strp += len;
        ptrp += 8;
    }
    stq_le_p(g2h_untagged(ptrp), 0);

    stq_le_p(g2h_untagged(argc_slot), argc);
    if (darwin_image_has_dylinker(im)) {
        stq_le_p(g2h_untagged(argc_slot - 8), im->mh_addr);
    }

    *sp_out = p;
    *applec_out = applec;
    return 0;
}

/*
 * Read the block back the way the guest will, and complain if it does not
 * read. dyld's start() takes x0 = sp and walks: [x0] is the mach_header,
 * [x0+8] argc, then argv until a NULL, envv until a NULL, the executable
 * path, and apple until a NULL -- which is KernelArgs::findApple(), and is why
 * this walks the same way rather than the way it was written.
 */
int darwin_stack_check(uint64_t sp, uint64_t mh_addr, char *const *argv,
                       char *const *envp, const char *exec_path, int applec,
                       const char **why)
{
    int i, has_dylinker = mh_addr != 0;
    uint64_t p = sp;
    const char *s;
    char exec_key[PATH_MAX + 32];

    /* Walk it the way the guest will: KernelArgs::findApple() reads the header
     * pointer, then argc, then argv to its NULL, envp to its NULL, the
     * executable path, and apple to its NULL. Anything that does not line up
     * with what was written is a bug here, not in the guest. */
    if (has_dylinker) {
        if (ldq_le_p(g2h_untagged(p)) != mh_addr) {
            *why = "the mach_header slot does not name the mapped header";
            return -1;
        }
        p += 8;
    }
    p += 8;                       /* argc: written, but the vectors start above
                                   * it, and dyld reads it only for itself */
    for (i = 0; argv[i]; i++) {
        if (ldq_le_p(g2h_untagged(p)) == 0) {
            *why = "argv ended in the guest before the host's argv did";
            return -1;
        }
        s = (const char *)g2h_untagged(ldq_le_p(g2h_untagged(p)));
        if (strcmp(s, argv[i]) != 0) {
            *why = "argv does not read back as it was written";
            return -1;
        }
        p += 8;
    }
    if (ldq_le_p(g2h_untagged(p)) != 0) {
        *why = "argv is not terminated";
        return -1;
    }
    p += 8;
    for (i = 0; envp[i]; i++) {
        s = (const char *)g2h_untagged(ldq_le_p(g2h_untagged(p)));
        if (strcmp(s, envp[i]) != 0) {
            *why = "envp does not read back as it was written";
            return -1;
        }
        p += 8;
    }
    if (ldq_le_p(g2h_untagged(p)) != 0) {
        *why = "envp is not terminated";
        return -1;
    }
    p += 8;
    darwin_executable_key(exec_path, exec_key, sizeof(exec_key));
    s = (const char *)g2h_untagged(ldq_le_p(g2h_untagged(p)));
    if (strcmp(s, exec_key) != 0) {
        *why = "the executable path slot does not hold executable_path=";
        return -1;
    }
    p += 8;
    for (i = 0; i < applec; i++) {
        if (ldq_le_p(g2h_untagged(p)) == 0) {
            *why = "the apple vector is shorter than the strings written";
            return -1;
        }
        p += 8;
    }
    if (ldq_le_p(g2h_untagged(p)) != 0) {
        *why = "the apple vector is not terminated";
        return -1;
    }
    return 0;
}

void darwin_stack_trace(uint64_t sp, int has_dylinker, const char *exec_path)
{
    uint64_t argc, p = sp;
    int i;

    if (has_dylinker) {
        info_report("darwin-user:   stack: mh 0x%" PRIx64 " at 0x%" PRIx64,
                    ldq_le_p(g2h_untagged(p)), p);
        p += 8;
    } else {
        info_report("darwin-user:   stack: no mh slot (an image with no "
                    "dylinker is entered with sp at argc)");
    }
    argc = ldq_le_p(g2h_untagged(p));
    info_report("darwin-user:   stack: sp 0x%" PRIx64 " argc %" PRIu64,
                sp, argc);
    p += 8;
    for (i = 0; i < (int)argc; i++, p += 8) {
        info_report("darwin-user:     argv[%d] \"%s\"",
                    i, (const char *)g2h_untagged(ldq_le_p(g2h_untagged(p))));
    }
    while (ldq_le_p(g2h_untagged(p)) != 0) {
        p += 8;
    }
    p += 8;
    while (ldq_le_p(g2h_untagged(p)) != 0) {
        info_report("darwin-user:     env \"%s\"",
                    (const char *)g2h_untagged(ldq_le_p(g2h_untagged(p))));
        p += 8;
    }
    p += 8;
    info_report("darwin-user:     \"%s\" (guest path \"%s\")",
                (const char *)g2h_untagged(ldq_le_p(g2h_untagged(p))),
                exec_path);
    p += 8;
    while (ldq_le_p(g2h_untagged(p)) != 0) {
        info_report("darwin-user:     apple \"%s\"",
                    (const char *)g2h_untagged(ldq_le_p(g2h_untagged(p))));
        p += 8;
    }
}

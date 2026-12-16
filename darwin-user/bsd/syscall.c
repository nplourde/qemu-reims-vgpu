/*
 * The Darwin trap dispatch, as XNU's handle_svc does it.
 *
 * Every EL0 `svc #imm` arrives here -- the immediate decides nothing, which
 * is what osfmk/arm64/sleh.c:2293 does and what FINDINGS 76 measured on the
 * running guest (svc #0x81 takes the same x16-keyed class as #0x80; XNU never
 * reads the immediate at all). The class is the low 32 bits of x16 as a
 * signed int, with the platform trap number tested first, then the sign;
 * inside the unix class the number is the call, raw -- the census rows are
 * raw BSD numbers (exit is x16 = 1, read is 3), so no class bits are added
 * or stripped here.
 *
 * Unix calls return the result in x0 with carry clear, or Darwin errno
 * with carry set. Unimplemented calls still report their number and PC.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "qemu/osdep.h"
#include "qemu/units.h"
#include "qemu/error-report.h"
#include "qemu.h"
#include "errno_defs.h"
#include "bsd/syscall.h"
#include "bsd/file.h"
#include "bsd/shared_region.h"
#include "mach/traps.h"

/* bsd/kern/syscalls.master, BSD domain: 1 { void exit(int rval) }. Named
 * with the DARWIN_ prefix because the host's own <syscall.h> also defines
 * SYS_exit, to a different number, and neither cares which guest it is for. */
#define DARWIN_SYS_exit 1
#define DARWIN_SYS_open 5
#define DARWIN_SYS_access 33
#define DARWIN_SYS_openat 463
#define DARWIN_SYS_fstatat64 470
#define DARWIN_SYS_stat64 338
#define DARWIN_SYS_fstat64 339
#define DARWIN_SYS_lstat64 340
#define DARWIN_SYS_pread 153
#define DARWIN_SYS_mmap 197
#define DARWIN_SYS_munmap 73
#define DARWIN_SYS_mprotect 74
#define DARWIN_SYS_csops 169
#define DARWIN_CS_OPS_STATUS 0
#define DARWIN_SYS_fsgetpath 427
#define DARWIN_SYS_map_with_linking_np 550
#define DARWIN_SYS_close 6
#define DARWIN_SYS_dup 41
#define DARWIN_SYS_fcntl 92
#define DARWIN_F_GETPATH 50
#define DARWIN_F_ADDFILESIGS_RETURN 97

/* bsd/kern/syscalls.master:372 { uint64_t thread_selfid (void) } */
#define DARWIN_SYS_thread_selfid 372
#define DARWIN_SYS_sysctl 202
#define DARWIN_SYS_mac_syscall 381
#define DARWIN_MAC_MAX_POLICY_NAME 32

/* bsd/kern/syscalls.master:38 { int sys_crossarch_trap(uint32_t name) } */
#define DARWIN_SYS_crossarch_trap 38

/* bsd/kern/syscalls.master:743 { int csrctl(uint32_t op, user_addr_t
 * useraddr, user_addr_t usersize) }, CONFIG_CSR branch. The two ops are
 * bsd/sys/csr.h:94-95, in enum order. */
#define DARWIN_SYS_csrctl          483
#define CSR_SYSCALL_CHECK          0
#define CSR_SYSCALL_GET_ACTIVE_CONFIG 1

/* bsd/kern/syscalls.master:445 { int shared_region_check_np(uint64_t
 * *start_address) }, NO_SYSCALL_STUB; the contract is vm_unix.c:998 and the
 * state machine it reads lives in bsd/shared_region.c. */
#define DARWIN_SYS_shared_region_check_np 294
#define DARWIN_SYS_shared_region_map_and_slide_2_np 536

/* bsd/kern/syscalls.master:65 { int getpid(void) }, :69 { int getuid(void)
 * }, :70 { int geteuid(void) }. The identity reads dyld's startup reaches
 * for; the writes beside them (setuid at :68) stay refused. */
#define DARWIN_SYS_getpid  20
#define DARWIN_SYS_getuid  24
#define DARWIN_SYS_geteuid 25

/* bsd/sys/crossarch.h:39-40: the one namespace, and the range check. */
#define DARWIN_CROSSARCH_ROSETTA            0
#define DARWIN_CROSSARCH_MAX_VALID_NAMESPACE DARWIN_CROSSARCH_ROSETTA

/*
 * handle_svc's three classes, in its order: platform first, then the sign of
 * trap_no. MACH_ARM_TRAP_ABSTIME and MACH_ARM_TRAP_CONTTIME (osfmk/mach/arm/
 * traps.h:36-37, sleh.c:2313-2320) are the two negative numbers XNU answers
 * in-kernel rather than through the Mach table; a guest reaches them only if
 * it executes the trap directly, because the commpage's fast path answers
 * mach_absolute_time without one -- and it is answered (FINDINGS 83), so
 * these refusals are about a guest choosing the slow path, not needing it.
 */
#define PLATFORM_SYSCALL_TRAP_NO ((int32_t)0x80000000)
#define MACH_ARM_TRAP_ABSTIME    (-3)
#define MACH_ARM_TRAP_CONTTIME   (-4)

int darwin_copyinstr(abi_ulong addr, char *buf, size_t limit)
{
    for (size_t i = 0; i < limit; i++) {
        if (!page_check_range(addr + i, 1, PAGE_VALID | PAGE_READ)) {
            return TARGET_EFAULT;
        }
        buf[i] = *(const char *)g2h_untagged(addr + i);
        if (!buf[i]) {
            return 0;
        }
    }
    return TARGET_ENAMETOOLONG;
}

static void unix_result(CPUARMState *env, const char *call, abi_long result)
{
    env->CF = result < 0;
    env->xregs[0] = result < 0 ? -result : result;
    if (loader_trace) {
        info_report("%s: result %" PRId64, call, (int64_t)result);
    }
}

/* XNU bsd/kern/kern_newsysctl.c:1193. newlen counts bytes, and the
 * name need not have a trailing NUL. No guest OIDs are registered yet. */
static int sysctl_name2oid(abi_ulong name, abi_ulong len)
{
    if (!len) {
        return -TARGET_ENOENT;
    }
    if (len >= DARWIN_MAXPATHLEN) {
        return -TARGET_ENAMETOOLONG;
    }
    if (!page_check_range(name, len, PAGE_VALID | PAGE_READ)) {
        return -TARGET_EFAULT;
    }
    if (loader_trace) {
        info_report("sysctl: name2oid %.*s", (int)len,
                    (const char *)g2h_untagged(name));
    }
    return -TARGET_ENOENT;
}

/* XNU kern_proc.c:csops_internal. STATUS copies one uint32_t when
 * the pointer is present, independent of usersize. The loader has not
 * verified the executable or assigned it any process signing flags.
 * The ad hoc hashes checked for the cache are separate file metadata. */
static int csops_status(int32_t pid, abi_ulong out)
{
    if (pid && pid != getpid()) {
        return -TARGET_ESRCH;
    }
    if (out) {
        if (!page_check_range(out, sizeof(uint32_t), PAGE_VALID | PAGE_WRITE)) {
            return -TARGET_EFAULT;
        }
        stl_le_p(g2h_untagged(out), 0);
    }
    return 0;
}

/* XNU mach/dyld_pager.h and bsd/vm/vm_unix.c. Validate the wire
 * envelope only. A valid request still needs a linking pager. */
static bool linking_envelope(abi_ulong regions, uint32_t count,
                             abi_ulong info, uint32_t size)
{
    const uint8_t *r, *h;
    uint32_t binds, nbinds, chains, len, format, segments;

    if (!count || count > 5 || size <= 40 || size >= 64 * MiB ||
        !page_check_range(regions, count * 32, PAGE_VALID | PAGE_READ) ||
        !page_check_range(info, size, PAGE_VALID | PAGE_READ)) {
        return false;
    }
    r = g2h_untagged(regions);
    h = g2h_untagged(info);
    format = lduw_le_p(h + 6);
    binds = ldl_le_p(h + 8);
    nbinds = ldl_le_p(h + 12);
    chains = ldl_le_p(h + 16);
    len = ldl_le_p(h + 20);
    if (ldl_le_p(h) != 7 || lduw_le_p(h + 4) != TARGET_PAGE_SIZE ||
        binds > size || nbinds > (size - binds) / (format == 3 ? 4 : 8) ||
        chains > size || len < 8 || len > size - chains) {
        return false;
    }
    segments = ldl_le_p(h + chains);
    if (segments > (len - 4) / 4) {
        return false;
    }
    /* dyld_chained_starts_in_segment has a 22-byte fixed prefix. */
    for (uint32_t i = 0; i < segments; i++) {
        uint32_t off = ldl_le_p(h + chains + 4 + i * 4);
        const uint8_t *seg;
        uint32_t bytes;

        if (!off) {
            continue;
        }
        if (off < 4 + segments * 4 || off > len || len - off < 22) {
            return false;
        }
        seg = h + chains + off;
        bytes = ldl_le_p(seg);
        if (bytes < 22 || bytes > len - off ||
            lduw_le_p(seg + 20) > (bytes - 22) / 2) {
            return false;
        }
    }
    for (uint32_t i = 0; i < count; i++) {
        const uint8_t *p = r + i * 32;
        uint32_t prot = ldl_le_p(p + 4);

        /* No execute or zero-fill. TPRO requires write. */
        if (ldl_le_p(p) != ldl_le_p(r) || (prot & (4 | 0x10)) ||
            ((prot & 0x200) && !(prot & 2))) {
            return false;
        }
        if (loader_trace) {
            info_report("link region %u: fd %d prot %#x offset %#" PRIx64
                        " address %#" PRIx64 " size %#" PRIx64,
                        i, (int32_t)ldl_le_p(p), prot, ldq_le_p(p + 8),
                        ldq_le_p(p + 16), ldq_le_p(p + 24));
        }
    }
    if (loader_trace) {
        info_report("link header: format %u binds %u at %u chains %u at %u"
                    " segments %u slide %#" PRIx64 " image %#" PRIx64,
                    format, nbinds, binds, len, chains, segments,
                    ldq_le_p(h + 24), ldq_le_p(h + 32));
    }
    return true;
}

static void unix_syscall(CPUARMState *env, int32_t number)
{
    switch (number) {
    case DARWIN_SYS_sysctl: {
        abi_ulong mib = env->xregs[0];
        uint32_t count = env->xregs[1];
        const uint8_t *oid;

        if (count < 2 || count > 12) { /* CTL_MAXNAME */
            unix_result(env, "sysctl", -TARGET_EINVAL);
            return;
        }
        if (!page_check_range(mib, count * 4, PAGE_VALID | PAGE_READ)) {
            unix_result(env, "sysctl", -TARGET_EFAULT);
            return;
        }
        oid = g2h_untagged(mib);
        if (count == 2 && ldl_le_p(oid) == 0 && ldl_le_p(oid + 4) == 3) {
            unix_result(env, "sysctl", sysctl_name2oid(env->xregs[4],
                                                       env->xregs[5]));
            return;
        }
        if (loader_trace) {
            info_report("sysctl: MIB %u.%u (%u components)",
                        ldl_le_p(oid), ldl_le_p(oid + 4), count);
        }
        break;
    }
    case DARWIN_SYS_mac_syscall: {
        char policy[DARWIN_MAC_MAX_POLICY_NAME];
        int err = darwin_copyinstr(env->xregs[0], policy, sizeof(policy));

        /* XNU security/mac_base.c:1564. No policy modules are registered
         * here, so no handler owns the opaque third argument. */
        if (!err && loader_trace) {
            info_report("__mac_syscall: policy %s call %d", policy,
                        (int32_t)env->xregs[1]);
        }
        unix_result(env, "__mac_syscall", err ? -err : -TARGET_ENOPOLICY);
        return;
    }
    case DARWIN_SYS_open:
        unix_result(env, "open", darwin_openat(DARWIN_AT_FDCWD,
                                               env->xregs[0], env->xregs[1]));
        return;
    case DARWIN_SYS_openat:
        unix_result(env, "openat", darwin_openat(env->xregs[0], env->xregs[1],
                                                 env->xregs[2]));
        return;
    case DARWIN_SYS_csops:
        if (loader_trace) {
            info_report("csops: pid %d operation %u size %" PRIu64,
                        (int32_t)env->xregs[0], (uint32_t)env->xregs[1],
                        env->xregs[3]);
        }
        if ((uint32_t)env->xregs[1] == DARWIN_CS_OPS_STATUS) {
            unix_result(env, "csops", csops_status(env->xregs[0], env->xregs[2]));
            return;
        }
        break;
    case DARWIN_SYS_map_with_linking_np:
        if (loader_trace) {
            info_report("map_with_linking_np: regions %u, link info bytes %u",
                        (uint32_t)env->xregs[1], (uint32_t)env->xregs[3]);
        }
        if (!linking_envelope(env->xregs[0], env->xregs[1],
                              env->xregs[2], env->xregs[3])) {
            unix_result(env, "map_with_linking_np", -TARGET_EINVAL);
            return;
        }
        break;
    case DARWIN_SYS_mprotect: {
        abi_ulong start = env->xregs[0];
        abi_ulong len = TARGET_PAGE_ALIGN(env->xregs[1]);
        uint32_t prot = env->xregs[2];
        int ret;

        if (loader_trace) {
            info_report("mprotect: %#" PRIx64 " size %#" PRIx64 " prot %#x",
                        (uint64_t)start, (uint64_t)len, prot);
        }
        if ((start & ~TARGET_PAGE_MASK) || (prot & ~7) ||
            (!len && env->xregs[1])) {
            ret = -TARGET_EINVAL;
        } else if (len && (!guest_range_valid_untagged(start, len) ||
                           !page_check_range(start, len, PAGE_VALID))) {
            ret = -TARGET_ENOMEM;
        } else {
            ret = target_mprotect(start, len, prot);
        }
        unix_result(env, "mprotect", ret);
        return;
    }
    case DARWIN_SYS_munmap: {
        abi_ulong start = env->xregs[0];
        abi_ulong len = TARGET_PAGE_ALIGN(env->xregs[1]);

        if (!len || (start & ~TARGET_PAGE_MASK) ||
            !guest_range_valid_untagged(start, len) ||
            !page_check_range(start, len, PAGE_VALID)) {
            unix_result(env, "munmap", -TARGET_EINVAL);
            return;
        }
        unix_result(env, "munmap", target_munmap(start, len));
        return;
    }
    case DARWIN_SYS_mmap:
        unix_result(env, "mmap",
                    darwin_mmap(env->xregs[0], env->xregs[1], env->xregs[2],
                                env->xregs[3], env->xregs[4], env->xregs[5]));
        return;
    case DARWIN_SYS_pread:
        unix_result(env, "pread",
                    darwin_pread(env->xregs[0], env->xregs[1],
                                 env->xregs[2], env->xregs[3]));
        return;
    case DARWIN_SYS_fsgetpath:
        unix_result(env, "fsgetpath",
                    darwin_fsgetpath(env->xregs[0], env->xregs[1],
                                     env->xregs[2], env->xregs[3]));
        return;
    case DARWIN_SYS_access:
        if ((uint32_t)env->xregs[1] == 0) { /* F_OK */
            unix_result(env, "access", darwin_access_exists(env->xregs[0]));
            return;
        }
        if (loader_trace) {
            info_report("access: mode %#x", (uint32_t)env->xregs[1]);
        }
        break;
    case DARWIN_SYS_stat64:
    case DARWIN_SYS_lstat64: {
        bool link = number == DARWIN_SYS_lstat64;

        unix_result(env, link ? "lstat64" : "stat64",
                    darwin_fstatat64(DARWIN_AT_FDCWD, env->xregs[0],
                                     env->xregs[1],
                                     link ? DARWIN_AT_SYMLINK_NOFOLLOW : 0));
        return;
    }
    case DARWIN_SYS_fstat64:
        unix_result(env, "fstat64", darwin_fstat64(env->xregs[0], env->xregs[1]));
        return;
    case DARWIN_SYS_fstatat64:
        unix_result(env, "fstatat64",
                    darwin_fstatat64(env->xregs[0], env->xregs[1],
                                     env->xregs[2], env->xregs[3]));
        return;
    case DARWIN_SYS_dup:
        unix_result(env, "dup", darwin_dup(env->xregs[0]));
        return;
    case DARWIN_SYS_close:
        unix_result(env, "close", darwin_close(env->xregs[0]));
        return;
    case DARWIN_SYS_fcntl:
        if ((uint32_t)env->xregs[1] == DARWIN_F_ADDFILESIGS_RETURN) {
            unix_result(env, "fcntl",
                        darwin_addfilesigs_return(env->xregs[0], env->xregs[2]));
            return;
        }
        if ((uint32_t)env->xregs[1] == DARWIN_F_GETPATH) {
            unix_result(env, "fcntl", darwin_getpath(env->xregs[0], env->xregs[2]));
            return;
        }
        if (loader_trace) {
            info_report("fcntl: fd %u cmd %u", (unsigned)env->xregs[0],
                        (unsigned)env->xregs[1]);
        }
        break;

    case DARWIN_SYS_exit:
        /* exit terminates the process with the low 8 bits of rval: that is
         * the wait status, and it is what the fixture gate reads back. */
        exit((int)((uint8_t)env->xregs[0]));

    case DARWIN_SYS_thread_selfid:
        /* XNU's per-boot thread token - 10661 of them in the 41-minute
         * soak - libsystem's cheap way to notice a thread change without a
         * port. This guest has one thread and its token cannot change;
         * when Phase 3's bsdthread_create brings more, the token becomes
         * their per-thread count and this row stops being a constant. The
         * return convention is XNU's (bsd-user got it from the same
         * sleh.c): value in x0, PSTATE carry clear on success, so the
         * branch-on-CF epilogue libsystem compiles takes the good path. */
        env->xregs[0] = 1;
        env->CF = 0;
        return;

    case DARWIN_SYS_crossarch_trap:
        /* bsd/kern/kern_crossarch.c:35-42 answers this without a server:
         * EINVAL for a namespace past the one that exists (Rosetta),
         * ENOTSUP for Rosetta itself - there is nothing AOT here either
         * way. The pc it arrived from is dyld's, which is the point: dyld
         * is asking whether the AOT/Rosetta machinery owns this process,
         * and any answer short of a Rosetta runtime says no. This is also
         * the first error a row has returned, and it follows XNU's
         * epilogue - bsd/dev/arm/systemcalls.c:141 "the ARM runtime will
         * call cerror if the carry bit is set after" the trap, :304 sets
         * it - errno in x0, CF set, run on. */
        env->xregs[0] = ((uint32_t)env->xregs[0]
                         > DARWIN_CROSSARCH_MAX_VALID_NAMESPACE)
            ? TARGET_EINVAL : TARGET_ENOTSUP;
        env->CF = 1;
        return;

    case DARWIN_SYS_csrctl: {
        /* bsd/kern/kern_csr.c:390 csrctl(op, useraddr, usersize), three
         * answers and no more: CHECK (0) tests the copied-in mask against
         * the active config, GET_ACTIVE_CONFIG (1) copies the config out,
         * anything else is ENOSYS. The active config this answers with is
         * 0 - SIP fully enabled, the stock release configuration, and the
         * most restrictive thing dyld can be told; every dyld branch that
         * reads it asks "may I do something developer-ish", and 0 says no.
         * Direct loads and stores at the guest address are the copyin/
         * copyout here: one address space, same as mprotect in
         * mach/traps.c. */
        uint64_t op = env->xregs[0];
        uint32_t *slot = (uint32_t *)(uintptr_t)env->xregs[1];
        uint64_t size = env->xregs[2];
        uint32_t config = 0;

        switch (op) {
        case CSR_SYSCALL_CHECK:
            if (!slot || size != sizeof(config)) {
                env->xregs[0] = TARGET_EINVAL;
                env->CF = 1;
                return;
            }
            env->xregs[0] = (*slot & config) == *slot ? 0 : TARGET_EPERM;
            env->CF = 0;
            return;
        case CSR_SYSCALL_GET_ACTIVE_CONFIG:
            if (!slot || size != sizeof(config)) {
                env->xregs[0] = TARGET_EINVAL;
                env->CF = 1;
                return;
            }
            *slot = config;
            env->xregs[0] = 0;
            env->CF = 0;
            return;
        default:
            env->xregs[0] = TARGET_ENOSYS;
            env->CF = 1;
            return;
        }
    }

    case DARWIN_SYS_shared_region_map_and_slide_2_np: {
        int ret;

        if (loader_trace) {
            info_report("shared_region_map_and_slide_2_np: %u files, %u mappings",
                        (uint32_t)env->xregs[0], (uint32_t)env->xregs[2]);
        }
        if (!(uint32_t)env->xregs[0] || !(uint32_t)env->xregs[2]) {
            unix_result(env, "shared_region_map_and_slide_2_np", 0);
            return;
        }
        ret = darwin_region_request(env, env->xregs[0], env->xregs[1],
                                    env->xregs[2], env->xregs[3]);
        unix_result(env, "shared_region_map_and_slide_2_np", ret);
        return;
    }

    case DARWIN_SYS_shared_region_check_np: {
        /* The first rung of phase 2's shared-cache support. dyld asks where
         * the shared region's first mapping is; an empty region answers
         * ENOMEM and dyld must open the cache before configuring it through
         * unix 536. The sentinel pointer values (-1: no more map_with_linking,
         * NULL: I unmapped it) are handled inside darwin_shared_region_check,
         * in XNU's order (vm_unix.c:1020-1035). x0 and CF follow every other
         * returning row: errno-or-zero in x0, CF set on error. */
        uint64_t *out = (uint64_t *)(uintptr_t)env->xregs[0];
        int error = darwin_shared_region_check(out);
        env->xregs[0] = error;
        env->CF = error != 0;
        return;
    }

    case DARWIN_SYS_getpid:
        /* XNU answers from current_pid() - the task's own pid in the guest
         * kernel (bsd/kern/kern_prot.c). There is no guest process table
         * here, so the honest number is the emulator's own: dyld and
         * anything later that keys on a pid gets one consistent identity
         * for this one task. */
        env->xregs[0] = (uint64_t)getpid();
        env->CF = 0;
        return;

    case DARWIN_SYS_getuid:
    case DARWIN_SYS_geteuid:
        /* XNU answers from the task's credential - cr_ruid for getuid,
         * cr_uid for geteuid. The emulator runs as one user and has no
         * credential machinery, so the host's own real and effective uids
         * are the faithful answer; the setuid writes stay refused. */
        env->xregs[0] = number == DARWIN_SYS_getuid ? getuid() : geteuid();
        env->CF = 0;
        return;

    }
    error_report("the guest asked for unix syscall %d at pc 0x%" PRIx64
                 " and it is not implemented; the priority list is the"
                 " mapped census soak (FINDINGS 76)",
                 number, (uint64_t)env->pc);
    exit(1);
}

static void mach_syscall(CPUARMState *env, int32_t number)
{
    /* The self-port traps answer and return; see mach/traps.c for what a
     * virtual port name is and where the ones that need a real server go. */
    if (darwin_mach_trap_local(env, number)) {
        return;
    }
    if (number == MACH_ARM_TRAP_ABSTIME || number == MACH_ARM_TRAP_CONTTIME) {
        error_report("the guest executed the mach_absolute_time/cont"
                     "time trap (%d) at pc 0x%" PRIx64 "; the commpage fast"
                     " path is the supported route (FINDINGS 83)",
                     number, (uint64_t)env->pc);
        exit(1);
    }
    error_report("the guest asked for Mach trap %d at pc 0x%" PRIx64
                 " and Mach ports are darlingserver's, not here yet",
                 number, (uint64_t)env->pc);
    exit(1);
}

static void platform_syscall(CPUARMState *env)
{
    /*
     * FINDINGS 76 could not name the selector because it watched x16 and
     * x17; osfmk/arm64/machine_routines.c:2562 reads it from x3:
     * code = (uint32_t)get_saved_state_reg(state, 3). Three behaviours,
     * all at machine_routines.c:2569-2585: 2 sets the thread's cthread
     * value from x0, 3 returns it in x0, and everything else - the removed
     * cache flushes 0 and 1, and unknown codes - returns having done
     * nothing. handle_svc calls this directly and follows it with
     * thread_exception_return (sleh.c:2307-2308), so unlike the unix class
     * this path never touches PSTATE carry: the epilogue that sets it is
     * not on the way out.
     *
     * The cthread slot is per-thread in XNU (thread_set_cthread_self).
     * This guest has one thread, so a static is that slot verbatim; when
     * bsdthread_create brings more, it moves next to the thread's other
     * per-thread state.
     */
    static uint64_t cthread_self;
    uint32_t code = (uint32_t)env->xregs[3];

    switch (code) {
    case 2: /* set cthread */
        /* machine_thread_set_tsd_base (osfmk/arm64/pcb.c:1392-1418) does two
         * things with this one value, and this row was doing neither to the
         * register: the thread's field (`thread->machine.cthread_self =
         * tsd_base`, pcb.c:1409) and, because it is the current thread, the
         * architectural register itself - `set_tpidrro(tsd_base)` at
         * pcb.c:1414, "for the current thread, activate the TSD base now",
         * a bare `msr TPIDRRO_EL0` (osfmk/arm/machdep_call.c:56-59). XNU
         * also zeroes a base above the task's map maximum (pcb.c:1400-1406);
         * there is no per-task map here, so every guest address is accepted -
         * dyld passes a pointer into its own mapped image.
         *
         * Why the register write matters, measured 2026-12-13: dyld installs
         * its TSD base through this row (__thread_set_tsd_base,
         * dyld+0x81cb8 in the arm64e slice the loader selects: x3 = 2,
         * x16 = 0x80000000), and every error path it takes afterwards reads
         * TPIDRRO_EL0 - _cerror_nocancel (dyld+0x31f4) loads the per-thread
         * errno pointer out of [TPIDRRO_EL0 + 8] at +0x3200, falling back to
         * a static only when that pointer is NULL. With the register left at
         * its reset value of 0 the load faults at address 0x8. That is how
         * this target first met the register: shared_region_check_np
         * answering ENOMEM (the empty-region answer, vm_unix.c:985-990)
         * sent dyld into cerror, and cerror died reading [0 + 8] - a host
         * SIGSEGV inside the TCG buffer that looked like a fault in our new
         * syscall row but was a fault in the error path after it. The offsets
         * are the slice's: the fat dyld carries two arm64e slices and the
         * other one lays these functions out differently (measured the same
         * day against the sub 0x8000000c slice before the running slice was
         * pinned down by the refused pc). */
        cthread_self = env->xregs[0];
        env->cp15.tpidrro_el[0] = cthread_self;
        return;
    case 3: /* get cthread */
        /* thread_get_cthread_self (osfmk/arm/machdep_call.c:69-76) reads the
         * register - get_tpidrro() - and asserts it equals the stored field;
         * with one thread and one writer they are the same value, and reading
         * the register is what XNU does. */
        env->xregs[0] = env->cp15.tpidrro_el[0];
        return;
    default:
        /* XNU kprintfs "unknown: %d" and returns with every register as
         * the guest left it. Same, without the kprintf. */
        return;
    }
}

void darwin_syscall(CPUARMState *env)
{
    int32_t trap_no = (int32_t)(uint32_t)env->xregs[16];

    if (trap_no == PLATFORM_SYSCALL_TRAP_NO) {
        platform_syscall(env);
        return;
    }
    if (trap_no < 0) {
        mach_syscall(env, trap_no);
        return;
    }
    unix_syscall(env, trap_no);
}

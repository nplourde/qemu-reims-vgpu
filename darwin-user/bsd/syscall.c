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
 * The table below is the census, taken from the top: right now it is one row.
 * That is not the shape of phase 1b's failure -- phase 1b's gate is a program
 * whose only trap is exit -- but the refusal of every other number has to say
 * which number was refused, because "unimplemented" without a number sends
 * whoever reads it to the wrong call. Where a call returns, it will return
 * through the carry flag: CF set means x0 is an errno (FINDINGS 76; bsd-user's
 * aarch64 handler uses the same convention). Until a call exists that can
 * return, nothing here needs to write it.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "qemu/osdep.h"
#include "qemu/error-report.h"
#include "qemu.h"
#include "errno_defs.h"
#include "bsd/syscall.h"
#include "mach/traps.h"

/* bsd/kern/syscalls.master, BSD domain: 1 { void exit(int rval) }. Named
 * with the DARWIN_ prefix because the host's own <syscall.h> also defines
 * SYS_exit, to a different number, and neither cares which guest it is for. */
#define DARWIN_SYS_exit 1

/* bsd/kern/syscalls.master:372 { uint64_t thread_selfid (void) } */
#define DARWIN_SYS_thread_selfid 372

/* bsd/kern/syscalls.master:38 { int sys_crossarch_trap(uint32_t name) } */
#define DARWIN_SYS_crossarch_trap 38

/* bsd/kern/syscalls.master:743 { int csrctl(uint32_t op, user_addr_t
 * useraddr, user_addr_t usersize) }, CONFIG_CSR branch. The two ops are
 * bsd/sys/csr.h:94-95, in enum order. */
#define DARWIN_SYS_csrctl          483
#define CSR_SYSCALL_CHECK          0
#define CSR_SYSCALL_GET_ACTIVE_CONFIG 1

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

static void unix_syscall(CPUARMState *env, int32_t number)
{
    switch (number) {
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
    default:
        error_report("the guest asked for unix syscall %d at pc 0x%" PRIx64
                     " and it is not implemented; the priority list is the"
                     " mapped census soak (FINDINGS 76)",
                     number, (uint64_t)env->pc);
        exit(1);
    }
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
        cthread_self = env->xregs[0];
        return;
    case 3: /* get cthread */
        env->xregs[0] = cthread_self;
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

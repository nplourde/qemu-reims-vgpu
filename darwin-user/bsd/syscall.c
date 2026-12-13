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
#include "bsd/syscall.h"

/* bsd/kern/syscalls.master, BSD domain: 1 { void exit(int rval) }. Named
 * with the DARWIN_ prefix because the host's own <syscall.h> also defines
 * SYS_exit, to a different number, and neither cares which guest it is for. */
#define DARWIN_SYS_exit 1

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

static G_NORETURN void unix_syscall(CPUARMState *env, int32_t number)
{
    switch (number) {
    case DARWIN_SYS_exit:
        /* exit terminates the process with the low 8 bits of rval: that is
         * the wait status, and it is what the fixture gate reads back. */
        exit((int)((uint8_t)env->xregs[0]));
    default:
        error_report("the guest asked for unix syscall %d at pc 0x%" PRIx64
                     " and it is not implemented; the priority list is the"
                     " mapped census soak (FINDINGS 76)",
                     number, (uint64_t)env->pc);
        exit(1);
    }
}

static G_NORETURN void mach_syscall(CPUARMState *env, int32_t number)
{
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

static G_NORETURN void platform_syscall(CPUARMState *env)
{
    /* The census could not name these calls even from inside the guest (76):
     * x16 says "platform", x17 carries an argument, and the selector is in
     * neither. Refuse with what is known. */
    error_report("the guest executed a platform syscall at pc 0x%" PRIx64
                 " (x17 0x%" PRIx64 "); the platform class is not implemented"
                 " and its selector is not yet named (FINDINGS 76)",
                 (uint64_t)env->pc, (uint64_t)env->xregs[17]);
    exit(1);
}

G_NORETURN void darwin_syscall(CPUARMState *env)
{
    int32_t trap_no = (int32_t)(uint32_t)env->xregs[16];

    if (trap_no == PLATFORM_SYSCALL_TRAP_NO) {
        platform_syscall(env);
    }
    if (trap_no < 0) {
        mach_syscall(env, trap_no);
    }
    unix_syscall(env, trap_no);
}

/*
 * The trap loop of a Darwin user-mode process, aarch64.
 *
 * The shape is linux-user's and bsd-user's, because the shape is what a TCG
 * user-mode loop is: run, take the exception, deal with it, run again. What
 * is Darwin-specific is only the EXCP_SWI case - and one thing XNU does that
 * has to be visible here: it does not look at the svc immediate, so neither
 * do we (sleh.c:2293, FINDINGS 76). Every EL0 svc that comes through is the
 * same call into the trap dispatch, whatever #imm it carried.
 *
 * The cases below EXCP_SWI are the honest state of their phases, each naming
 * itself rather than pretending to be a signal: memory faults never reach
 * this loop (cpu_loop_exit_sigsegv in signal.c takes them where signal.c can
 * report them), and an illegal instruction is not an illegal instruction
 * *signal* until Phase 2 builds the Mach signal frame that would carry it.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "qemu/osdep.h"
#include "qemu/error-report.h"
#include "qemu.h"
#include "accel/tcg/cpu-loop.h"
#include "user/cpu_loop.h"
#include "target/arm/syndrome.h"
#include "bsd/syscall.h"

void cpu_loop(CPUARMState *env)
{
    CPUState *cs = env_cpu(env);
    int trapnr;

    for (;;) {
        cpu_exec_start(cs);
        trapnr = cpu_exec(cs);
        cpu_exec_end(cs);
        qemu_process_cpu_events(cs);

        switch (trapnr) {
        case EXCP_SWI:
            /* The one class the syndrome has to vouch for: QEMU also raises
             * EXCP_SWI for hvc and smc, and those are not how Darwin asks
             * for the kernel - XNU would take them at EL0 as they come,
             * which is not at all. An answered trap simply runs on: the pc
             * already sits past the svc, which is what a returning kernel
             * call is. */
            if (syn_get_ec(env->exception.syndrome) == EC_AA64_SVC) {
                darwin_syscall(env);
                break;
            }
            error_report("the guest executed hvc/smc at pc 0x%" PRIx64
                         "; a Darwin process at EL0 has no reason to",
                         (uint64_t)env->pc);
            exit(1);

        case EXCP_INTERRUPT:
            /* A host-side stop request; the guest state did not change and
             * there is nothing to deliver until signal.c grows delivery. */
            break;

        case EXCP_ATOMIC:
            cpu_exec_step_atomic(cs);
            break;

        case EXCP_UDEF:
            error_report("the guest executed an undefined instruction at pc"
                         " 0x%" PRIx64 " (syndrome 0x%08" PRIx64"); SIGILL delivery"
                         " is not written (Phase 2)",
                         (uint64_t)env->pc, (uint64_t)env->exception.syndrome);
            exit(1);

        case EXCP_BKPT:
        case EXCP_DEBUG:
            error_report("the guest hit a breakpoint/watchpoint at pc 0x%"
                         PRIx64 "; debug state is not written (Phase 2)",
                         (uint64_t)env->pc);
            exit(1);

        case EXCP_DATA_ABORT:
        case EXCP_PREFETCH_ABORT:
            /* Unreachable by construction: the helpers that would raise
             * these call cpu_loop_exit_sigsegv/sigbus instead (signal.c),
             * which report and stop. Reaching here is the fork's bug, not
             * the guest's, and it says so as one. */
            error_report("data/prefetch abort reached the cpu loop at pc 0x%"
                         PRIx64 " instead of signal.c", (uint64_t)env->pc);
            abort();

        default:
            error_report("unrecognized exception %d at guest pc 0x%" PRIx64,
                         trapnr, (uint64_t)env->pc);
            abort();
        }
    }
}

/*
 * Signals: the Darwin numbers, the host numbers, and the space between them.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "qemu/osdep.h"
#include "qemu/error-report.h"
#include "qemu/log.h"
#include "qemu.h"
#include "user/cpu_loop.h"
#include "user/signal.h"
#include "accel/tcg/cpu-ops.h"

/*
 * Darwin has no real-time signals. Its set is the BSD set, 1..31, plus the
 * thread library's SIGTHR at 32; XNU's NSIG is 32 and sysconf(_SC_RTSIG_MAX)
 * is 0. The host Linux we run on has real-time signals 34..64 and uses them
 * for its own threading. So the two signal spaces are small on one side,
 * large on the other, and identical in almost no place above 6.
 *
 * Two tables, indexed by signal number, because every attempt to compute one
 * from the other with arithmetic has been tried somewhere and always ends in
 * an off-by-one at number 7. A zero means "no equivalent", which is a real
 * answer and not a hole: it says the guest cannot ask for that signal and the
 * host will not deliver it.
 */

/* Host (Linux/x86-64) signal number -> Darwin signal number. */
static const int host_to_darwin[TARGET_NSIG] = {
/*   0 */  0,
/*   1 SIGHUP    */  1,
/*   2 SIGINT    */  2,
/*   3 SIGQUIT   */  3,
/*   4 SIGILL    */  4,
/*   5 SIGTRAP   */  5,
/*   6 SIGABRT   */  6,
/*   7 SIGBUS    */  10,
/*   8 SIGFPE    */  8,
/*   9 SIGKILL   */  9,
/*  10 SIGUSR1   */  30,
/*  11 SIGSEGV   */  11,
/*  12 SIGUSR2   */  31,
/*  13 SIGPIPE   */  13,
/*  14 SIGALRM   */  14,
/*  15 SIGTERM   */  15,
/*  16 SIGSTKFLT */  0,   /* Linux-only; the guest never sees it */
/*  17 SIGCHLD   */  20,
/*  18 SIGCONT   */  19,
/*  19 SIGSTOP   */  17,
/*  20 SIGTSTP   */  18,
/*  21 SIGTTIN   */  22,
/*  22 SIGTTOU   */  21,
/*  23 SIGURG    */  16,
/*  24 SIGXCPU   */  24,
/*  25 SIGXFSZ   */  25,
/*  26 SIGVTALRM */  26,
/*  27 SIGPROF   */  27,
/*  28 SIGWINCH  */  28,
/*  29 SIGIO     */  23,
/*  30 SIGPWR    */  0,   /* Linux-only; nothing in Darwin corresponds */
/*  31 SIGSYS    */  12,
};

/* Darwin signal number -> host (Linux/x86-64) signal number. */
static const int darwin_to_host[TARGET_NSIG] = {
/*   0 */  0,
/*   1 SIGHUP  */  1,
/*   2 SIGINT  */  2,
/*   3 SIGQUIT */  3,
/*   4 SIGILL  */  4,
/*   5 SIGTRAP */  5,
/*   6 SIGABRT */  6,
/*   7 SIGEMT  */  0,   /* no host equivalent; see force_sig below */
/*   8 SIGFPE  */  8,
/*   9 SIGKILL */  9,
/*  10 SIGBUS  */  7,
/*  11 SIGSEGV */  11,
/*  12 SIGSYS  */  31,
/*  13 SIGPIPE */  13,
/*  14 SIGALRM */  14,
/*  15 SIGTERM */  15,
/*  16 SIGURG  */  23,
/*  17 SIGSTOP */  19,
/*  18 SIGTSTP */  20,
/*  19 SIGCONT */  18,
/*  20 SIGCHLD */  17,
/*  21 SIGTTIN */  22,
/*  22 SIGTTOU */  21,
/*  23 SIGIO   */  29,
/*  24 SIGXCPU */  24,
/*  25 SIGXFSZ */  25,
/*  26 SIGVTALRM */  26,
/*  27 SIGPROF  */  27,
/*  28 SIGWINCH */  28,
/*  29 SIGINFO  */  0,   /* no host equivalent; ^T is a tty thing */
/*  30 SIGUSR1  */  30,
/*  31 SIGUSR2  */  31,
};

int host_to_target_signal(int sig)
{
    if (sig < 1 || sig >= TARGET_NSIG) {
        /* Including every real-time signal: the guest has no number for one. */
        return 0;
    }
    return host_to_darwin[sig];
}

int target_to_host_signal(int sig)
{
    if (sig < 1 || sig >= TARGET_NSIG) {
        return 0;
    }
    return darwin_to_host[sig];
}

/*
 * A host signal used to interrupt a thread that is blocked in the emulator
 * rather than in guest code, so that it notices a pending guest signal. It has
 * to be a signal the guest cannot install a handler for, which rules out all
 * of 1..31; a real-time signal is free in the guest's eyes because the guest
 * has no real-time signals.
 */
int host_interrupt_signal;

void signal_init(void)
{
    /*
     * The first real-time signal. It needs no negotiation with the guest and
     * no search for a free number, because the guest has no real-time signals
     * to be holding it: see the note above the tables.
     *
     * If a second internal signal is ever needed - linux-user spends one
     * telling host SIGABRT from guest SIGABRT - take SIGRTMIN + 1, and say
     * here why the guest cannot want it.
     */
    host_interrupt_signal = SIGRTMIN;

    /*
     * Nothing else installed. That is not an oversight: signal.c is the next file
     * after this one to grow, and installing a handler that cannot build a
     * Darwin signal frame would turn a clean crash into a corrupt guest stack.
     *
     * Until then, a fault in guest code is a fault in host code and kills the
     * emulator, which is loud, and the loader's own faults are host faults all
     * the way down.
     */
}

/*
 * The two ways a guest memory access can fault. Both are reached from
 * accel/tcg/user-exec.c with the guest address and the access type.
 *
 * Neither can do the right thing yet, and the right thing is specific enough
 * to be worth stating: SIGSEGV and SIGBUS are two of the handful of signals
 * whose siginfo the guest can actually act on, because si_addr and si_code are
 * how a guest handler tells a stack overflow from a wild pointer, and a Mach
 * thread has to be moved onto the signal trampoline with a saved machine
 * state (the MACH_STATE_VARIANT signature, PAC-signed link edit register and
 * all) that only Phase 2 builds. Raising the signal without that would hand
 * the guest a frame it would walk off the end of.
 *
 * So: report what the guest touched, from where, and stop. A guest that faults
 * is a bug to look at, and this makes it look like one.
 */
static void report_guest_fault(CPUState *cpu, vaddr addr,
                               MMUAccessType access_type, const char *which,
                               bool maperr)
{
    CPUArchState *env = cpu_env(cpu);
    const char *kind = access_type == MMU_INST_FETCH ? "execute" :
                       access_type == MMU_DATA_STORE ? "write" : "read";

    error_report("qemu-aarch64-darwin: guest %s fault: %s 0x%" VADDR_PRIx
                 "%s", which, kind, addr, maperr ? " (unmapped)" : "");
    /*
     * The program counter, not the host return address: the host return
     * address names a line of TCG helper, and the guest PC names the guest.
     */
    error_report("  at guest pc 0x%" PRIx64 " (tid %d)",
                 (uint64_t)env->pc, (int)cpu->thread_id);
}

G_NORETURN void cpu_loop_exit_sigsegv(CPUState *cpu, vaddr addr,
                                      MMUAccessType access_type,
                                      bool maperr, uintptr_t ra)
{
    (void)ra;
    report_guest_fault(cpu, addr, access_type, "SIGSEGV", maperr);
    exit(1);
}

G_NORETURN void cpu_loop_exit_sigbus(CPUState *cpu, vaddr addr,
                                     MMUAccessType access_type,
                                     uintptr_t ra)
{
    (void)ra;
    report_guest_fault(cpu, addr, access_type, "SIGBUS", false);
    exit(1);
}

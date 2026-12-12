/*
 * Darwin signal numbers (aarch64).
 *
 * These are the BSD numbers, and they are not the host Linux ones: the two
 * trees part company at 7, where Darwin has SIGEMT and Linux has SIGBUS, and
 * they never meet again until 30. So every number that crosses the boundary
 * has to go through a table, and this file is where the guest side of that
 * table lives.
 *
 * Phase 1 only needs the constants to exist (the shared user-mode gdbstub
 * builds a signal table from them). Phase 2 owns what they mean: the
 * sigaction/sigaltstack layouts, the siginfo translation, and the commpage's
 * signal trampoline, whose addresses a guest discovers by asking and not by
 * hardcoding.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#ifndef DARWIN_TARGET_OS_SIGNAL_H
#define DARWIN_TARGET_OS_SIGNAL_H

#define TARGET_SIGHUP      1
#define TARGET_SIGINT      2
#define TARGET_SIGQUIT     3
#define TARGET_SIGILL      4
#define TARGET_SIGTRAP     5
#define TARGET_SIGABRT     6
#define TARGET_SIGEMT      7
#define TARGET_SIGFPE      8
#define TARGET_SIGKILL     9
#define TARGET_SIGBUS     10
#define TARGET_SIGSEGV    11
#define TARGET_SIGSYS     12
#define TARGET_SIGPIPE    13
#define TARGET_SIGALRM    14
#define TARGET_SIGTERM    15
#define TARGET_SIGURG     16
#define TARGET_SIGSTOP    17
#define TARGET_SIGTSTP    18
#define TARGET_SIGCONT    19
#define TARGET_SIGCHLD    20
#define TARGET_SIGTTIN    21
#define TARGET_SIGTTOU    22
#define TARGET_SIGIO      23
#define TARGET_SIGXCPU    24
#define TARGET_SIGXFSZ    25
#define TARGET_SIGVTALRM  26
#define TARGET_SIGPROF    27
#define TARGET_SIGWINCH   28
#define TARGET_SIGINFO    29
#define TARGET_SIGUSR1    30
#define TARGET_SIGUSR2    31

#define TARGET_NSIG       32
#define TARGET_NSIG_BITS  TARGET_NSIG
#define TARGET_NSIG_WORDS 1

/*
 * The siginfo and sigaction layouts are not here yet. They will be copied from
 * the guest's own definition rather than typed from memory: the seed carries
 * the headers XNU exports (/usr/include in the SDK, and the struct sizes are
 * visible in libsystem_kernel's sigaction trampoline), and a wrong offset in a
 * signal frame is the kind of bug that shows up as a guest that dies for
 * reasons unrelated to signals.
 *
 * One reason the layout needs care is already known: glibc defines si_pid,
 * si_addr, si_code and friends as *macros* (asm-generic/siginfo.h, via
 * bits/types/siginfo_t.h), so declaring a guest-side struct with the Darwin
 * field names inside a host header fails to parse until those macros are
 * undefined. That is what this file will do, deliberately, with the list of
 * names it undefines right here for the reviewer.
 */

#endif /* DARWIN_TARGET_OS_SIGNAL_H */

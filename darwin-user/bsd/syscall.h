/*
 * The Darwin trap dispatch: what svc #0x80 (and every other EL0 svc) means.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#ifndef DARWIN_USER_BSD_SYSCALL_H
#define DARWIN_USER_BSD_SYSCALL_H

#include "cpu.h"

/*
 * One Darwin trap, taken. The class is the low 32 bits of x16 read as a
 * signed int - osfmk/mach/arm/thread_status.h:1027 get_saved_state_svc_number
 * and osfmk/arm64/sleh.c:2293 handle_svc, and FINDINGS 76 is the measurement
 * that says the svc immediate decides nothing - so this one call is the whole
 * three-way dispatch: unix, Mach, platform.
 *
 * It can return now: the first traps that answer and let the guest run on
 * are the four self-port Mach traps (mach/traps.c). The classes whose every
 * case still ends the process - unimplemented unix calls, Mach traps no local
 * answer covers, the platform class - keep ending it, naming the number.
 */
void darwin_syscall(CPUARMState *env);

#endif /* DARWIN_USER_BSD_SYSCALL_H */

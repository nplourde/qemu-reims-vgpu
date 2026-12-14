/*
 * Mach traps answered here rather than by a Mach server.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#ifndef DARWIN_USER_MACH_TRAPS_H
#define DARWIN_USER_MACH_TRAPS_H

#include "cpu.h"

/*
 * One negative-x16 Mach trap. Returns true when it answered - x0 (and the
 * scalar outs from x1) already written, the caller just runs on. False is
 * the caller's problem: everything still to be answered talks to a server
 * (ports, vm, the dserver) and is Phase 4's darlingserver, not this file.
 */
bool darwin_mach_trap_local(CPUARMState *env, int32_t number);

#endif /* DARWIN_USER_MACH_TRAPS_H */

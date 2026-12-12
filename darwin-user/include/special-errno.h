/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * QEMU internal errno values for emulating the Darwin kernel ABI.
 *
 * These are the codes the emulator keeps to itself: they never reach a guest
 * register as an errno, because the trap handler turns each one into whatever
 * the guest expects (ERESTARTSYS becomes "re-execute the svc", and nothing
 * else). They must therefore not collide with a real errno in either
 * direction: Darwin's go to 106 (ECTLR), the host Linux's go to 133, and both
 * are dense below 40.
 */

#ifndef DARWIN_SPECIAL_ERRNO_H
#define DARWIN_SPECIAL_ERRNO_H

/*
 * The syscall should be restarted: the main loop winds the guest PC back over
 * the svc instruction so it runs again after the signal that interrupted it.
 */
#define QEMU_ERESTARTSYS  512

/*
 * Returned from a sigreturn that has already written the guest registers, so
 * the main loop must not store the trap-time copy over the top of them.
 */
#define QEMU_ESIGRETURN   513

/*
 * A plugin moved the PC (and possibly registers) deliberately; the main loop
 * must not restore the trap-time register state.
 */
#define QEMU_ESETPC       514

#endif /* DARWIN_SPECIAL_ERRNO_H */

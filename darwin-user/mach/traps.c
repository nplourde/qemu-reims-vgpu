/*
 * Mach traps this emulator answers itself, without a server.
 *
 * task_self, thread_self, host_self and mach_reply_port are the four traps
 * whose entire answer is a port *name*: no right behind it that anyone can
 * check, no message traffic, no kernel object with a lifecycle. XNU hands
 * them out of the current thread/task/vmap with no blocking; an emulator
 * that has a current thread and task in its own sense - one host thread per
 * guest thread, one guest process per qemu process, which is the whole
 * threading model here - can hand out a name of its own, and does.
 *
 * The names below are virtual, and that is load-bearing to admit rather than
 * hide: a guest that sends a message on the task port is going somewhere
 * Phase 4's darlingserver answers, and a trap that forwards there is not this
 * file. What the virtual names must satisfy is what the guest can actually
 * observe of them: they are not MACH_PORT_NULL (0), they are stable for a
 * process's life, and mach_port_deallocate accepts exactly them (see below).
 *
 * Numbers are osfmk/mach/syscall_sw.h's kernel_trap(...) table, the same one
 * the census report's negative x16 rows resolved against: mach_reply_port
 * -26, thread_self_trap -27, task_self_trap -28, host_self_trap -29.
 *
 * Returns follow arm64 Mach trap convention - kern_return_t in x0, scalar
 * results in x1 upward - with CF clear for success. These four take no
 * arguments, which is why this file can answer them by number alone.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "qemu/osdep.h"
#include "qemu.h"
#include "mach/traps.h"

#define KERN_SUCCESS             0
#define KERN_INVALID_ADDRESS     1
#define KERN_PROTECTION_FAILURE  2

/*
 * The virtual names. XNU's own names for these are per-boot numbers in a
 * rights table (a task port on a real machine has looked like 0x100000003),
 * but nothing a guest may *do* with them in this phase depends on the value,
 * only on it naming one of the four. Small constants make a leak into a
 * message or a port-deallocate trivially recognisable in a dump.
 */
#define DARWIN_PORT_REPLY  4
#define DARWIN_PORT_THREAD 3
#define DARWIN_PORT_TASK   2
#define DARWIN_PORT_HOST   1

/* kernel_trap numbers, syscall_sw.h:103-106, and :90 for vm_protect. */
#define MACH_REPLY_PORT_TRAP  (-26)
#define THREAD_SELF_TRAP      (-27)
#define TASK_SELF_TRAP        (-28)
#define HOST_SELF_TRAP        (-29)
#define VM_PROTECT_TRAP       (-14)  /* _kernelrpc_mach_vm_protect_trap */

/* vm_prot_t, osfmk/mach/vm_prot.h:8-10. */
#define VM_PROT_READ     0x01
#define VM_PROT_WRITE    0x02
#define VM_PROT_EXECUTE  0x04

/*
 * mach_vm_protect on this vm map. XNU's vm map and the host's address space
 * are one and the same thing here - every guest mapping was made by host
 * mmap at its guest address (mmap.c) - so the honest answer to "protect
 * [addr, size)" is the host's own mprotect, and an unmapped range fails the
 * way XNU's would fail: KERN_INVALID_ADDRESS, from the host's ENOMEM.
 *
 * Two words on what this does not model, because it cannot: setmax (x3)
 * distinguishes cur from max protection in XNU, and a host mprotect has one
 * protection to give - the max of a range here is its cur, forever. Nothing
 * in this phase reads max back (vm_read would be where that lie surfaces,
 * and it is not answered). Guest pages are 16 KiB, so every guest-aligned
 * range is host-page aligned on any Linux host page size that divides 16 K;
 * 64 KiB hosts would widen a protection here, and the guest cannot observe
 * which page the host actually narrowed.
 */
static bool mach_vm_protect(CPUARMState *env)
{
    uint64_t addr = env->xregs[1];
    uint64_t size = env->xregs[2];
    uint32_t prot = (uint32_t)env->xregs[4];
    int host_prot = 0;

    if (prot & VM_PROT_READ) {
        host_prot |= PROT_READ;
    }
    if (prot & VM_PROT_WRITE) {
        host_prot |= PROT_WRITE;
    }
    if (prot & VM_PROT_EXECUTE) {
        host_prot |= PROT_EXEC;
    }

    if (!size || (addr & ~TARGET_PAGE_MASK) || (size & ~TARGET_PAGE_MASK)) {
        env->xregs[0] = KERN_INVALID_ADDRESS;
        return true;
    }
    if (mprotect((void *)addr, size, host_prot) != 0) {
        env->xregs[0] = errno == ENOMEM ? KERN_INVALID_ADDRESS
                                        : KERN_PROTECTION_FAILURE;
        return true;
    }
    env->xregs[0] = KERN_SUCCESS;
    return true;
}

bool darwin_mach_trap_local(CPUARMState *env, int32_t number)
{
    uint64_t name;

    switch (number) {
    case VM_PROTECT_TRAP:
        return mach_vm_protect(env);
    case MACH_REPLY_PORT_TRAP:
        name = DARWIN_PORT_REPLY;
        break;
    case THREAD_SELF_TRAP:
        name = DARWIN_PORT_THREAD;
        break;
    case TASK_SELF_TRAP:
        name = DARWIN_PORT_TASK;
        break;
    case HOST_SELF_TRAP:
        name = DARWIN_PORT_HOST;
        break;
    default:
        return false;
    }

    env->xregs[0] = KERN_SUCCESS;
    env->xregs[1] = name;
    /* CF: clear for success. It is already clear - the dispatch that got us
     * here never set it, and the trap entry inherited the guest's PSTATE -
     * but "already" is the kind of reason that outlives its truth, so say
     * where it will have to be set when a failing trap joins this switch:
     * CF and an errno/kern_return_t in x0, the way bsd-user's handler does
     * it. */
    return true;
}

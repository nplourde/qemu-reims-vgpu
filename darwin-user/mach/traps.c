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
 * One value comes back, and it comes back in x0: arm_set_mach_syscall_ret
 * writes saved_state64(state)->x[0] and nothing else (osfmk/arm64/bsd_arm64.c:
 * 78-85, called for every trap at :292). For the four traps below that value
 * *is* the port name - each is declared .mach_trap_returns_port = 1
 * (syscall_sw.c:134 for task_self) and its C function returns a mach_port_t,
 * not a kern_return_t. There is no second result register on this ABI; an
 * earlier revision of this file put the name in x1 beside a KERN_SUCCESS in
 * x0, and dyld's _mach_init cached that 0 as its task port (dyld slice 1,
 * _mach_init at +0x4c28: bl _task_self_trap; str w0, [sTaskPort]), after
 * which every mach_vm_map it made addressed port 0 and was refused.
 *
 * These four take no arguments, which is why this file can answer them by
 * number alone.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "qemu/osdep.h"
#include "qemu.h"
#include "qemu/error-report.h"
#include "qemu/host-utils.h"
#include "exec/page-protection.h"
#include "user/page-protection.h"
#include "errno_defs.h"
#include "mach/traps.h"

#define KERN_SUCCESS             0
#define KERN_INVALID_ADDRESS     1
#define KERN_PROTECTION_FAILURE  2
#define KERN_NO_SPACE            3   /* kern_return.h:83 */
#define KERN_INVALID_ARGUMENT    4   /* kern_return.h:89 */
#define MACH_SEND_INVALID_DEST   0x10000003  /* message.h:1330 */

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
#define VM_DEALLOCATE_TRAP    (-12)
#define VM_PROTECT_TRAP       (-14)  /* _kernelrpc_mach_vm_protect_trap */
#define VM_ALLOCATE_TRAP      (-10)
#define VM_MAP_TRAP           (-15)  /* _kernelrpc_mach_vm_map_trap */

/* vm_prot_t, osfmk/mach/vm_prot.h:8-10. */
#define VM_PROT_READ     0x01
#define VM_PROT_WRITE    0x02
#define VM_PROT_EXECUTE  0x04

/* osfmk/mach/vm_statistics.h:276-290, the flag values of a vm map. */
#define VM_FLAGS_FIXED          0x00000000
#define VM_FLAGS_ANYWHERE       0x00000001
#define VM_FLAGS_PURGABLE       0x00000002
#define VM_FLAGS_4GB_CHUNK      0x00000004
#define VM_FLAGS_RANDOM_ADDR    0x00000008
#define VM_FLAGS_NO_CACHE       0x00000010
#define VM_FLAGS_PERMANENT      0x00000080
#define VM_FLAGS_TPRO           0x00001000  /* = VM_FLAGS_HW */
#define VM_FLAGS_OVERWRITE      0x00004000
#define VM_FLAGS_SUPERPAGE_MASK 0x00070000
#define VM_FLAGS_RETURN_DATA_ADDR    0x00100000
#define VM_FLAGS_RETURN_4K_DATA_ADDR 0x00800000
#define VM_FLAGS_ALIAS_MASK     0xff000000

/*
 * vm_statistics.h:333-347: the bits a user map may carry. Anything outside
 * this set is kernel-only, and mach_vm_map_external refuses it with
 * KERN_INVALID_ARGUMENT before any mapping happens (osfmk/vm/vm_user.c:
 * 795-797) - the filter below is that refusal, not a policy of ours.
 */
#define VM_FLAGS_USER_ALLOCATE \
    (VM_FLAGS_FIXED | VM_FLAGS_ANYWHERE | VM_FLAGS_PURGABLE | \
     VM_FLAGS_4GB_CHUNK | VM_FLAGS_RANDOM_ADDR | VM_FLAGS_NO_CACHE | \
     VM_FLAGS_PERMANENT | VM_FLAGS_OVERWRITE | VM_FLAGS_SUPERPAGE_MASK | \
     VM_FLAGS_TPRO | VM_FLAGS_ALIAS_MASK)
#define VM_FLAGS_USER_MAP \
    (VM_FLAGS_USER_ALLOCATE | VM_FLAGS_RETURN_DATA_ADDR | VM_FLAGS_RETURN_4K_DATA_ADDR)

/* Both traps operate on whole guest pages of the current task. Keep the
 * host mapping and TCG page flags in sync through the target VM helpers.
 * Max protection is still approximated by current protection. */
static bool mach_vm_change(CPUARMState *env, bool deallocate)
{
    uint64_t addr = env->xregs[1];
    uint64_t size = env->xregs[2];
    uint64_t start = addr & TARGET_PAGE_MASK;
    uint64_t len;
    int ret;

    if ((uint32_t)env->xregs[0] != DARWIN_PORT_TASK) {
        env->xregs[0] = MACH_SEND_INVALID_DEST;
        return true;
    }
    if (!size) {
        env->xregs[0] = KERN_SUCCESS;
        return true;
    }
    if (!guest_range_valid_untagged(addr, size)) {
        env->xregs[0] = KERN_INVALID_ADDRESS;
        return true;
    }
    len = TARGET_PAGE_ALIGN(addr - start + size);
    if (!len || !page_check_range(start, len, PAGE_VALID)) {
        env->xregs[0] = KERN_INVALID_ADDRESS;
        return true;
    }
    if (deallocate) {
        ret = target_munmap(start, len);
    } else {
        int prot = env->xregs[4] & (VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE);

        ret = target_mprotect(start, len, prot);
    }
    env->xregs[0] = ret == 0 ? KERN_SUCCESS :
                    ret == -TARGET_ENOMEM ? KERN_INVALID_ADDRESS :
                    KERN_PROTECTION_FAILURE;
    if (loader_trace && deallocate && !ret) {
        info_report("mach_vm_deallocate: unmapped %#" PRIx64 " size %#" PRIx64,
                    start, len);
    }
    return true;
}

/*
 * mach_vm_map on this vm map, following the kernelrpc XNU itself runs
 * (osfmk/ipc/mach_kernelrpc.c:108-131): the target port must name the current
 * task or the answer is MACH_SEND_INVALID_DEST; the requested address is
 * copied in from *addr; the map is anonymous - object NULL, offset 0, both
 * hardcoded by the kernelrpc - through mach_vm_map_external, which refuses
 * any flag outside VM_FLAGS_USER_MAP with KERN_INVALID_ARGUMENT (vm_user.c:
 * 795-797); on success the mapped address is copied back out through the
 * same slot.
 *
 * The argument registers are x0-x5 in the order mach_traps.h:734-742
 * declares them (target, addr, size, mask, flags, cur_protection): for a
 * 64-bit client the kernel bcopy's the saved state's x[] array straight into
 * the argument slots, one register per argument (osfmk/arm64/bsd_arm64.c:
 * 116-117, with x[] first in arm_saved_state64, thread_status.h:416-417).
 * The munge string in the trap table (syscall_sw.c:121, munge_wwllww) is
 * 32-bit-compat packing and never runs on this path - which is why the
 * widths in it do not match the six declarations.
 *
 * The map itself is target_mmap: guest addresses are host addresses here, so
 * an anonymous guest map is a host MAP_PRIVATE|MAP_ANONYMOUS map at the same
 * address. What target_mmap cannot be, and where, is written at each site.
 */
static bool mach_vm_map(CPUARMState *env, bool allocate)
{
    uint32_t target = (uint32_t)env->xregs[0];
    uint64_t *addr_slot = (uint64_t *)(uintptr_t)env->xregs[1];
    uint64_t size = env->xregs[2];
    /* mach_kernelrpc.c:59. Allocate has no mask or protection argument.
     * Its fourth argument is flags and VM_PROT_DEFAULT is read/write. */
    uint64_t mask = allocate ? 0 : env->xregs[3];
    uint32_t flags = env->xregs[allocate ? 3 : 4];
    uint32_t allowed = allocate ? VM_FLAGS_USER_ALLOCATE : VM_FLAGS_USER_MAP;
    uint32_t cur_prot = allocate ? VM_PROT_READ | VM_PROT_WRITE : env->xregs[5];
    const char *call = allocate ? "mach_vm_allocate" : "mach_vm_map";
    int prot = 0;
    abi_ulong align = 0;
    abi_long mapped;

    if (loader_trace) {
        info_report("%s: target %u slot %#" PRIx64 " size %#" PRIx64
                    " mask %#" PRIx64 " flags %#x cur %#x at pc %#" PRIx64,
                    call, target, (uint64_t)(uintptr_t)addr_slot, size, mask,
                    flags, cur_prot, env->pc);
    }

    /* kernelrpc.c:109-115: a port that does not name the current task
     * answers MACH_SEND_INVALID_DEST. In XNU "names the current task" means
     * the task's own control port or a pinned-self name (ipc_tt.c's
     * port_name_to_current_task_internal_noref nulls every other
     * translation); one task here, one name for it, so the comparison is
     * against DARWIN_PORT_TASK and nothing else. */
    if (target != DARWIN_PORT_TASK) {
        env->xregs[0] = MACH_SEND_INVALID_DEST;
        return true;
    }

    /* kernelrpc.c:117-120 copies the requested address in through the slot,
     * and a failed copyin answers what XNU's would: KERN_INVALID_ADDRESS.
     * The page table says whether the slot is guest memory - target_mmap and
     * stack.c register every mapping they make - so the check is the page
     * table's, not a guess about dyld. */
    if (!addr_slot ||
        !page_check_range(env->xregs[1], sizeof(*addr_slot),
                          PAGE_VALID | PAGE_READ | PAGE_WRITE)) {
        env->xregs[0] = KERN_INVALID_ADDRESS;
        return true;
    }

    /* vm_user.c:795-797: kernel-only flags are refused before anything is
     * mapped. The bits that pass the filter and do nothing here are inert
     * for reasons worth keeping: PURGABLE and NO_CACHE want a pageout policy
     * this process has none of; PERMANENT and ALIAS_MASK serve I/O Kit, which
     * is not here; RANDOM_ADDR, 4GB_CHUNK and SUPERPAGE_MASK are placement
     * preferences - ANYWHERE below is deterministic bump allocation and the
     * host picks page sizes; RETURN_DATA_ADDR and RETURN_4K_DATA_ADDR move
     * the returned address into the page, and with the offset hardcoded to 0
     * there is no in-page offset to return; TPRO wants hardware tags. */
    if (flags & ~allowed) {
        env->xregs[0] = KERN_INVALID_ARGUMENT;
        return true;
    }

    if (cur_prot & VM_PROT_READ) {
        prot |= PROT_READ;
    }
    if (cur_prot & VM_PROT_WRITE) {
        prot |= PROT_WRITE;
    }
    if (cur_prot & VM_PROT_EXECUTE) {
        prot |= PROT_EXEC;
    }
    /* max_protection is VM_PROT_ALL by the kernelrpc's own call and has no
     * host counterpart - the same single lie vm_protect tells about setmax:
     * a range's max here is its cur, forever. Nor is XNU's write+execute
     * refusal (vm_map.c:2990-3020, code signing enforcement) modelled: there
     * is no code signing model to enforce it against yet. */

    if (flags & VM_FLAGS_ANYWHERE) {
        /* XNU uses the input address as a hint for ANYWHERE maps and takes
         * the result from the search (vm_map.c:3219-3221); there is no hint
         * channel here and the search bumps from mmap_next_start. Nothing in
         * this phase checks where an ANYWHERE map lands - dyld reads the
         * answer back out of the slot, which is whatever was written there.
         *
         * The mask is the alignment the found address must respect: XNU's
         * search answers KERN_NO_SPACE unless (start & mask) == 0, and for a
         * canonical mask - 2^n - 1, which is every one measured so far, the
         * first being dyld's 0x3fff for the guest's 16 KiB page - that is
         * n-bit alignment, which target_mmap_align honours by searching the
         * page table's interval tree for an aligned hole (mmap.c). A
         * non-canonical mask has no single boundary satisfying it and would
         * need the store search's general hole walk; none is modelled, so one
         * is refused rather than rounded. */
        if (mask != 0) {
            if (mask == UINT64_MAX || (mask & (mask + 1)) != 0) {
                error_report("mach_vm_map: non-canonical alignment mask "
                             "%#" PRIx64 " is not modelled", mask);
                exit(1);
            }
            align = ctz64(mask + 1);
        }
        mapped = target_mmap_align(0, size, prot, MAP_PRIVATE | MAP_ANONYMOUS,
                                   -1, 0, align);
    } else {
        /* VM_FLAGS_FIXED (0x0): the exact address, with map's own alignment
         * rule - vm_map.c:2514-2516 answers KERN_NO_SPACE when (start &
         * mask) is nonzero. target_mmap enforces the page alignment of the
         * start itself and rounds the size up to pages, as vm_map does. */
        if (mask != 0 && ((*addr_slot) & mask)) {
            env->xregs[0] = KERN_NO_SPACE;
            return true;
        }
        uint64_t len = TARGET_PAGE_ALIGN(size);
        int placement = MAP_FIXED_NOREPLACE;

        if (!len || !guest_range_valid_untagged(*addr_slot, len)) {
            env->xregs[0] = KERN_INVALID_ARGUMENT;
            return true;
        }
        /* Replacement is supported for an existing guest range. A fresh
         * allocation must never replace an unrelated host mapping. */
        if ((flags & VM_FLAGS_OVERWRITE) &&
            page_check_range(*addr_slot, len, PAGE_VALID)) {
            placement = MAP_FIXED;
        }
        mapped = target_mmap(*addr_slot, size, prot,
                             MAP_PRIVATE | MAP_ANONYMOUS | placement, -1, 0);
    }

    if (mapped < 0) {
        /* A fixed allocation that collides also has no space. */
        env->xregs[0] = (mapped == -TARGET_ENOMEM || mapped == -TARGET_EEXIST)
                        ? KERN_NO_SPACE : KERN_INVALID_ARGUMENT;
        return true;
    }

    /* kernelrpc.c:125-127: on success the mapped address goes back through
     * the slot. A direct store, for the reason the load above was a direct
     * load: one address space. */
    *addr_slot = mapped;
    env->xregs[0] = KERN_SUCCESS;

    if (loader_trace) {
        info_report("%s: mapped %#" PRIx64 " size %#" PRIx64
                    " prot %#x flags %#x", call, (uint64_t)mapped, size, prot,
                    flags);
    }
    return true;
}

bool darwin_mach_trap_local(CPUARMState *env, int32_t number)
{
    uint64_t name;

    switch (number) {
    case VM_DEALLOCATE_TRAP:
        return mach_vm_change(env, true);
    case VM_PROTECT_TRAP:
        return mach_vm_change(env, false);
    case VM_ALLOCATE_TRAP:
    case VM_MAP_TRAP:
        return mach_vm_map(env, number == VM_ALLOCATE_TRAP);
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

    /* The port name is the whole answer, and x0 is where XNU puts it
     * (bsd_arm64.c:78-85, :292). No kern_return_t beside it: a trap that
     * returns a port has no status channel, which is why the MACF filter's
     * rejection path turns a refusal into MACH_PORT_NULL for exactly these
     * traps (bsd_arm64.c:256-258) rather than setting a code somewhere. */
    env->xregs[0] = name;
    return true;
}

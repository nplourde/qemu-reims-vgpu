/*
 * qemu darwin user mode definition
 *
 *  User-mode emulation of Apple's arm64 macOS userland: the guest is Darwin,
 *  the host is Linux, and the translation layer is this directory plus the
 *  out-of-process Mach server (docs/research/DARWIN-USER.md).
 *
 *  A sibling of linux-user/ and bsd-user/, following bsd-user/'s shape rather
 *  than linux-user/'s: the Darwin syscall surface is still being discovered
 *  (contrib/plugins/darwin-census.c counted what a real macOS boot actually
 *  calls), so what exists is kept in front of the reader rather than behind a
 *  generator.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#ifndef DARWIN_QEMU_H
#define DARWIN_QEMU_H

#include <sys/param.h>

#include "qemu/int128.h"
#include "cpu.h"
#include "qemu/units.h"
#include "accel/tcg/cpu-ldst.h"

#include "user/abitypes.h"
#include "user/cpu_loop.h"
#include "user/page-protection.h"
#include "user/guest-host.h"
#include "user/mmap.h"

#include "exec/page-protection.h"

/*
 * Signal numbers. Only the constants are needed this far; delivery, the
 * siginfo layout and the trampoline are Phase 2.
 */
#include "target_os_signal.h"

/*
 * Host page size as the user-mode TCG backend wants it: the real host page
 * size, floored at nothing special. A 16 KiB guest page on a 4 KiB host is
 * carried by TARGET_PAGE_SIZE, and the guest's pages are mapped with an
 * explicit size, so nothing here rounds the host up to 16 KiB.
 */
extern uintptr_t qemu_host_page_size;
extern intptr_t qemu_host_page_mask;
#define HOST_PAGE_ALIGN(addr) ROUND_UP((addr), qemu_host_page_size)

/*
 * What the loader worked out about the program image. Small on purpose: a
 * Mach-O segment is already host-mappable, there is no relocation pass here
 * and no interpreter to run.
 */
struct image_info {
    abi_ulong load_bias;      /* slide applied to every segment vmaddr */
    abi_ulong start_code;
    abi_ulong end_code;
    abi_ulong start_data;
    abi_ulong end_data;
    abi_ulong brk;            /* first address past every writable segment */
    abi_ulong start_stack;    /* value handed to the guest stack pointer */
    abi_ulong arg_start;      /* argv strings in the guest stack */
    abi_ulong arg_end;
    abi_ulong env_start;      /* envp strings in the guest stack */
    abi_ulong env_end;
    abi_ulong entry;          /* entry point, slide included */
    /*
     * What the user-mode gdbstub's qOffsets packet reports as Text= and Data=.
     * For a slid Mach-O both are the slide; they are kept apart because the
     * packet asks for them apart, and because a non-pie image has both zero.
     */
    abi_ulong code_offset;
    abi_ulong data_offset;
    bool          is_pie;     /* MH_PIC: the load address is not fixed */
};

/*
 * What the loader kept about the program file itself. The struct name is
 * inherited rather than invented: the shared user-mode gdbstub reads
 * ts->bprm->filename when asked which executable it is debugging.
 */
struct task_bprm {
    const char *filename;
};

/*
 * Per-thread state; one host thread per guest thread, as in bsd-user. A guest
 * thread is a host thread from the first, which is what lets a Mach thread
 * port name a host thread without a scheduler.
 */
struct TaskState {
    pid_t ts_tid;             /* host tid, which is also the guest's idea of it */
    struct TaskState *next;
    struct image_info *info;
    struct task_bprm *bprm;
    /*
     * This thread's Mach port name, assigned by the emulator. Port names are
     * opaque host-side identifiers, not guest pointers, so a guest name can be
     * validated against a table instead of dereferenced.
     */
    uint32_t thread_port;
    /*
     * Nonzero when a host signal arrived that the guest still has to take;
     * the safe-syscall retry path tests it, so an interrupted call comes back
     * to the trap handler instead of returning into guest code.
     */
    int signal_pending;
};

/* One host thread per guest thread; the thread's own CPU is reached through
 * this, the same way bsd-user and linux-user do it. */
extern __thread CPUState *thread_cpu;

/* Guest CPU state at the point the program starts, filled by the loader. */
struct target_pt_regs {
    uint64_t regs[29];
    uint64_t sp;
    uint64_t pc;
    uint64_t pstate;
};

static inline TaskState *get_task_state(CPUState *cs)
{
    TaskState *ts = (TaskState *) cs->opaque;
    g_assert(ts != NULL);
    return ts;
}

/*
 * The sysroot: the extracted seed prefix (System + Data merged view) that the
 * guest's absolute paths resolve under. Set by -L; every host-side open of a
 * guest path goes through it.
 */
extern const char *darwin_prefix;

/*
 * -loader-trace, parsed in main.c. The loader and the first rung of syscall
 * rows report through it; a row that answers a call dyld is expected to make
 * thousands of times (mach_vm_map is already one) traces under this flag and
 * not beside it, so the flag has to be reachable from where the rows live.
 */
extern bool loader_trace;

/* Signal number translation; see the tables in signal.c. */
int host_to_target_signal(int sig);

/* The end of everything mapped so far; the brk and the next image both grow
 * above it. Defined in mmap.c. */
abi_ulong target_mmap_end(void);

/*
 * target_mmap with an alignment channel: the no-hint reservation must land
 * on a 1 << align boundary when align is nonzero. include/user/mmap.h fixes
 * the six-argument signature for every user target, so this lives here and
 * mmap.c's plain target_mmap delegates to it with align 0.
 */
abi_long target_mmap_align(abi_ulong start, abi_ulong len, int prot,
                           int flags, int fd, off_t offset, abi_ulong align);

void target_set_brk(abi_ulong new_brk);
void syscall_init(void);
void signal_init(void);

/* What a guest fork()/vfork() has to do around the host fork(). */
void fork_start(void);
void fork_end(pid_t pid);

#endif /* DARWIN_QEMU_H */

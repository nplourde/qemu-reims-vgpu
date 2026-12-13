/*
 * aarch64 Darwin CPU: how the guest enters the emulator, and what CPU it
 * needs to be.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#ifndef DARWIN_TARGET_ARCH_CPU_H
#define DARWIN_TARGET_ARCH_CPU_H

/*
 * Default CPU model. "max" is not a preference. The arm64e system library and
 * the dyld shared cache are built with pointer authentication, so a CPU
 * without FEAT_PAuth faults on the first authenticated pointer it meets; and
 * "max" is the model that has it. The fallback the plan allows for -- running
 * with signing treated as identity -- is not implemented and is not wanted
 * while there is still a difference it would hide.
 */
#define DARWIN_DEFAULT_CPU_MODEL "max"

/*
 * Darwin's timebase is 24 MHz on every Apple silicon machine the guest will
 * believe it is running on, and mach_absolute_time() counts it. QEMU's ARM
 * generic timer answers CNTFRQ_EL0 from this property; the guest reads the
 * same number again through the commpage's physical-timebase field (Phase 3),
 * and the two have to agree or time runs at the wrong rate.
 */
#define DARWIN_TIMEBASE_HZ 24000000ULL

/*
 * The trap that enters the Darwin kernel.
 *
 * Aarch64 Linux user code executes `svc #0`; Darwin executes `svc #0x80` and
 * the kernel's vector reads the call number out of x16, not x8. The sign of
 * x16 selects the class, which is why the dispatch in cpu_loop.c reads it as
 * a signed value:
 *
 *   x16 >= 0            unix system call (SYS_syscall table)
 *   x16 <  0            Mach trap (mach_msg2_trap and friends)
 *   x16 == 0x80000000   platform syscall (platform_syscall entry points)
 *
 * The error convention is the carry flag: on return, CF == 1 means x0 is an
 * errno, CF == 0 means x0 is the result. bsd-user's aarch64 handler already
 * uses that convention, which is one of the reasons this target follows it.
 */
#define DARWIN_SVC_IMM       0x80
#define DARWIN_PLATFORM_NUM  0x80000000LL

/* Initialize the CPU state for running a task. */
static inline void target_cpu_init(CPUArchState *env,
                                   struct target_pt_regs *regs)
{
    int i;

    if (!arm_feature(env, ARM_FEATURE_AARCH64)) {
        error_report("the selected CPU cannot run an arm64 guest");
        exit(1);
    }

    for (i = 0; i < 29; i++) {
        env->xregs[i] = regs->regs[i];
    }
    /*
     * x29 and x30 are not in struct target_pt_regs, and that is by design:
     * LC_UNIXTHREAD carries them as separate fields (arm_thread_state64_t
     * is x[29], fp, lr, sp, pc, cpsr), and a process begins with both
     * zero - the first frame has no caller to name.
     */
    env->xregs[29] = 0;
    env->xregs[30] = 0;
    env->xregs[31] = regs->sp;
    env->pc = regs->pc;

    /*
     * The reset pstate is already EL0/AArch64, which is where a Darwin
     * process starts. PAC keys keep their reset value: a Phase 1 arm64 (not
     * arm64e) binary does not authenticate, and when one does, the keys it
     * installs come from the commpage/KERN_PROC_ADVISORY_SLOCK route, not
     * from here.
     */
}

#endif /* DARWIN_TARGET_ARCH_CPU_H */

/*
 *  qemu darwin user main
 *
 *  Entry point for the aarch64-darwin-user target: parse our options, bring up
 *  TCG and one CPU, and hand the Mach-O image to the loader.
 *
 *  Shaped after bsd-user/main.c. Where it differs is where Darwin differs:
 *  there is no ELF interpreter to run (a macOS executable is loaded at its
 *  preferred address or slid by dyld, and the dynamic linker itself is Phase
 *  5), and the CPU model has to carry FEAT_PAuth because the arm64e system
 *  library and shared cache authenticate pointers on the way through every
 *  call.
 *
 *  SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "qemu/osdep.h"
#include <sys/resource.h>

#include "qemu/help-texts.h"
#include "qemu/log.h"
#include "qemu/units.h"
#include "qemu/accel.h"
#include "qemu-version.h"

#include "qapi/error.h"
#include "qemu.h"
#include "qemu/config-file.h"
#include "qemu/error-report.h"
#include "qemu/path.h"
#include "qemu/help_option.h"
#include "qemu/module.h"
#include "qemu/plugin.h"
#include "qemu/envlist.h"
#include "qemu/cutils.h"
#include "user/guest-base.h"
#include "user/page-protection.h"
#include "accel/accel-ops.h"
#include "accel/tcg/cpu-loop.h"
#include "tcg/startup.h"
#include "exec/log.h"
#include "trace/control.h"
#include "crypto/init.h"
#include "qemu/guest-random.h"
#include "exec/page-vary.h"

#include "target_arch_cpu.h"
#include "macho.h"
#include "stack.h"
#include "commpage.h"
#include "bsd/shared_region.h"

/*
 * TODO: Remove these and rely only on qemu_real_host_page_size(). They are
 * what the shared user-mode TCG backend still rounds to; see qemu.h.
 */
uintptr_t qemu_host_page_size;
intptr_t qemu_host_page_mask;

/* The CPU this host thread is running; one host thread per guest thread. */
__thread CPUState *thread_cpu;

bool qemu_cpu_is_self(CPUState *cpu)
{
    return cpu == thread_cpu;
}

/*
 * The highest guest address that can exist. With no reservation this is the
 * whole guest space, which is what lets the page table skip its 32-bit fast
 * path; see the comment on -R below for why we do not reserve.
 */
unsigned long guest_addr_max = ~0ul;

static bool opt_one_insn_per_tb;

/* -loader-trace: report every segment the Mach-O loader maps. Extern in
 * qemu.h: syscall rows trace under it too (mach/traps.c). */
bool loader_trace;

/*
 * Where the main executable goes.
 *
 * XNU slides a MH_PIE image, and dyld, by a random amount inside a range the
 * vm_map chooses. A fixed base is not a shortcut here: it is what makes the
 * gate reproducible, and nothing about running macOS depends on where its
 * text landed. The value is the address the linker already gave these
 * binaries, which is why the slide this returns is 0 for every executable in
 * the seed and non-zero only for images linked at 0, dyld among them.
 *
 * Keeping the first mapped segment at or above the first page is not
 * decoration either: with guest_base 0 a mapping at 0 *is* the host's null
 * page, and then a null dereference in the guest reads a real page instead of
 * faulting, which is the one thing a loader must not quietly trade away.
 */
#define MAIN_IMAGE_BASE 0x100000000ULL

/*
 * The machine the guest is told it has, published through the commpage (and,
 * when the trap dispatch answers sysctl, through hw.ncpu/hw.memsize -- both
 * must read these numbers, not the host's).
 *
 * One CPU because TCG user mode runs this guest on one host thread; the
 * commpage's kUP bit tracks that, and the thread phase has to revisit both.
 * Eight GiB because that is the default RAM of the full-system profile
 * (docs/LAUNCHER.md: DEFAULT_RAM), so a script that asks either guest how big
 * its machine is gets the same answer.
 */
#define DARWIN_GUEST_NCPUS   1
#define DARWIN_GUEST_MEMSIZE (8 * GiB)

static uint64_t main_image_slide(const DarwinImage *im)
{
    uint64_t low = im->min_vmaddr & (uint64_t)TARGET_PAGE_MASK;

    if (low >= MAIN_IMAGE_BASE) {
        return 0;
    }
    return MAIN_IMAGE_BASE - low;
}

#ifdef CONFIG_PLUGIN
static QemuPluginList plugins = QTAILQ_HEAD_INITIALIZER(plugins);
#endif

/*
 * The guest page size, which is TARGET_PAGE_SIZE now that target/arm/cpu-param.h
 * fixes it for this target. Asserting it here is the point: if the target ever
 * drifts back to a host-derived page size, this is where it becomes a build
 * failure instead of a guest whose segments do not line up with its own page
 * table. The host page is deliberately not rounded to it.
 */
#define DARWIN_TARGET_PAGE_SIZE  TARGET_PAGE_SIZE
QEMU_BUILD_BUG_ON(DARWIN_TARGET_PAGE_SIZE != 16384);

unsigned long reserved_va;

/*
 * The guest sysroot prefix. Empty means "no prefix": a Darwin absolute path is
 * used as it is, which is right when the emulator is pointed at a directory
 * tree that already is the guest root, and wrong in every other case. It cannot
 * be NULL, because init_paths() reads it unconditionally.
 */
const char *darwin_prefix = "";

/*
 * Darwin's timebase, and why nothing here sets it.
 *
 * The plan was to pin the guest generic timer to Apple's 24 MHz through
 * -cpu max,cntfrq=... That does not work, for two independent reasons, and the
 * second says the whole idea is the wrong model of what macOS does:
 *
 *   1. A user-mode build has no cntfrq property. arm_cpu_post_init() adds it
 *      inside the #ifndef CONFIG_USER_ONLY block that opens before the
 *      "Not DEFINE_PROP_UINT32" comment for psci-conduit and closes after the
 *      generic-timer property, and arm_cpu_realizefn() says the rest out loud:
 *      "0 means the board didn't set a value, use the default. (We also get
 *      here for the CONFIG_USER_ONLY case.)" A user target runs the virtual
 *      counter at GTIMER_DEFAULT_HZ, and asking for the property fails at CPU
 *      creation with "can't apply global max-arm-cpu.cntfrq=24000000: Property
 *      'max-arm-cpu.cntfrq' not found".
 *
 *   2. macOS userland never asks the CPU how fast the timer is. In the seed's
 *      own libsystem_kernel.dylib (arm64 slice) CNTFRQ_EL0 is read zero times
 *      across all of __text; scripts/darwin-user/timebase-probe.py is the scan
 *      that counts it. What mach_absolute_time does execute is a seqcount
 *      around CNTVCT_EL0 and a multiply by constants the kernel published in
 *      the commpage:
 *
 *        ldrb w2, [x3, #8]    ; x3 = 0xFFFFFC088, the commpage timebase block
 *        ...                  ; w2 selects the conversion (0, 2, 3)
 *        isb
 *        ldr  x1, [x3]        ; validity counter, first read
 *        mrs  x0, cntvct_el0  ; the generic counter
 *        ldr  x2, [x3]        ; and its recheck
 *        cmp  x1, x2
 *
 *      So the guest learns the tick period from a page we synthesize, not from
 *      a register, and the counter it does read is already answered. Under
 *      CONFIG_USER_ONLY, target/arm/helper.c registers CNTVCT_EL0 with
 *      .access = PL0_R -- "in user-mode most of the generic timer registers are
 *      inaccessible however modern kernels (4.12+) allow access to
 *      cntvct_el0" -- and reads it as cpu_get_clock() /
 *      gt_cntfrq_period_ns(cpu), which is the host monotonic clock in
 *      nanoseconds, because a user-mode CPU lands on GTIMER_DEFAULT_HZ and a
 *      period of 1 ns. A commpage that publishes a multiplier of 1, and a
 *      mach_timebase_info of {1, 1}, is then exactly right: mach_absolute_time
 *      counts host nanoseconds. Bending an emulator property to match Apple's
 *      24 MHz would be rearranging the emulator to match a number nothing in
 *      the guest reads.
 *
 * Both counter views libsystem_kernel executes are there for the CPU this
 * defaults to: CNTVCTSS_EL0 is registered from its own table
 * (gen_timer_ecv_cp_reginfo) when aa64_ecv_traps holds, and -cpu max sets
 * ID_AA64MMFR0.ECV to 2, which is what aa64_ecv_traps reads. What still wants a
 * guest that can execute two reads is the end-to-end number -- that the value
 * tracks the host clock -- and the order of operations at startup, because the
 * mode byte at commpage+0xC090 has three arms (0, 2, 3) and 0 means "not
 * initialised yet" and takes the trap path, so the block has to be filled
 * before the first mach_absolute_time rather than lazily.
 */

void fork_start(void)
{
    /* Phase 4 (threads, fork/vfork) fills this in; the stub keeps the link
     * honest about what a fork of a guest process has to do. */
}

void fork_end(pid_t pid)
{
    (void)pid;
}

static void usage(void)
{
    printf("Usage: qemu-aarch64-darwin [options] program [args...]\n"
           "Options:\n"
           "-h       show this help\n"
           "-version print version\n"
           "-cpu MODEL   guest CPU model (default: " DARWIN_DEFAULT_CPU_MODEL ")\n"
           "-L PREFIX    guest sysroot: the extracted seed prefix that a\n"
           "             Darwin absolute path resolves under\n"
           "-E VAR=VAL   set an environment variable for the guest\n"
           "-U VAR       unset an environment variable for the guest\n"
           "-d LOGFLAGS  enable QEMU logging\n"
           "-D FILE      log to FILE\n"
           "-loader-trace  report every segment the Mach-O loader maps\n"
           "-one-insn-per-tb  one guest instruction per translation block\n"
           "\n"
           "The program must be a Mach-O arm64/arm64e binary from the guest\n"
           "sysroot. See docs/research/DARWIN-USER.md for what is emulated.\n");
    exit(1);
}

static void version(void)
{
    printf("qemu-aarch64-darwin version %s\n", QEMU_VERSION);
    printf("Copyright (c) 2025 the mBoot authors\n");
    printf(QEMU_COPYRIGHT "\n");
    printf("  guest page size : %d bytes\n", DARWIN_TARGET_PAGE_SIZE);
    printf("  default cpu     : %s (FEAT_PAuth)\n", DARWIN_DEFAULT_CPU_MODEL);
    exit(0);
}

int main(int argc, char **argv)
{
    const char *filename;
    const char *cpu_model;
    const char *log_file = NULL;
    const char *log_mask = NULL;
    CPUArchState *env;
    CPUState *cpu;
    int argi, host_page_size;
    const char *r;
    char **target_environ, **wrk;
    envlist_t *envlist;

    if (argc <= 1) {
        usage();
    }

    error_init(argv[0]);
    module_call_init(MODULE_INIT_TRACE);
    qemu_init_cpu_list();
    module_call_init(MODULE_INIT_QOM);

    envlist = envlist_create();
    for (wrk = environ; *wrk != NULL; wrk++) {
        continue;
    }
    while (wrk != environ) {
        wrk--;
        (void) envlist_setenv(envlist, *wrk);
    }

    /*
     * The host page size stays the host page size. A 16 KiB guest page on a
     * 4 KiB host is the normal direction for QEMU user mode (guest pages
     * larger than host pages work; the reverse needs reserved_va); rounding
     * the host up here would be the wrong cure and is what linux-user does
     * for 32-bit guests only.
     */
    qemu_host_page_size = qemu_real_host_page_size();
    qemu_host_page_mask = -qemu_host_page_size;

    cpu_model = NULL;
    qemu_add_opts(&qemu_trace_opts);
    qemu_plugin_add_opts();

    argi = 1;
    for (;;) {
        if (argi >= argc) {
            break;
        }
        r = argv[argi];
        if (r[0] != '-') {
            break;
        }
        argi++;
        r++;
        if (!strcmp(r, "-")) {
            break;
        } else if (!strcmp(r, "h") || !strcmp(r, "-help") || !strcmp(r, "help")) {
            usage();
        } else if (!strcmp(r, "version") || !strcmp(r, "-version")) {
            version();
        } else if (!strcmp(r, "d")) {
            if (argi >= argc) {
                break;
            }
            log_mask = argv[argi++];
        } else if (!strcmp(r, "D")) {
            if (argi >= argc) {
                break;
            }
            log_file = argv[argi++];
        } else if (!strcmp(r, "E")) {
            r = argv[argi++];
            if (envlist_setenv(envlist, r) != 0) {
                usage();
            }
        } else if (!strcmp(r, "U")) {
            r = argv[argi++];
            if (envlist_unsetenv(envlist, r) != 0) {
                usage();
            }
        } else if (!strcmp(r, "L")) {
            darwin_prefix = argv[argi++];
        } else if (!strcmp(r, "cpu")) {
            cpu_model = argv[argi++];
            if (is_help_option(cpu_model)) {
                /* list_cpus() is the softmmu one; naming the default is enough
                 * here because only "max" is a useful answer. */
                printf("max\n");
                exit(1);
            }
        } else if (!strcmp(r, "loader-trace")) {
            loader_trace = true;
        } else if (!strcmp(r, "one-insn-per-tb") || !strcmp(r, "singlestep")) {
            opt_one_insn_per_tb = true;
        } else if (!strcmp(r, "plugin")) {
#ifdef CONFIG_PLUGIN
            r = argv[argi++];
            qemu_plugin_opt_parse(r, &plugins);
#else
            error_report("plugins are not enabled in this build");
            exit(1);
#endif
        } else {
            usage();
        }
    }

    /* init debug */
    {
        int mask = 0;
        if (log_mask) {
            mask = qemu_str_to_log_mask(log_mask);
            if (!mask) {
                qemu_print_log_usage(stdout);
                exit(1);
            }
        }
        qemu_set_log_filename_flags(log_file, mask, &error_fatal);
    }

    if (argi >= argc) {
        usage();
    }
    filename = argv[argi];

    if (!trace_init_backends()) {
        exit(1);
    }
    trace_init_file();
#ifdef CONFIG_PLUGIN
    qemu_plugin_load_list(&plugins, &error_fatal);
#endif

    /* Search the sysroot prefix for a guest path. */
    init_paths(darwin_prefix);

    if (cpu_model == NULL) {
        cpu_model = DARWIN_DEFAULT_CPU_MODEL;
    }

    {
        char *cpu_type = g_strdup(cpu_model);
        const char *type = parse_cpu_option(cpu_type);

        /* init tcg before creating CPUs, as it decides the page settings */
        AccelState *accel = current_accel();
        AccelClass *ac = ACCEL_GET_CLASS(accel);

        accel_init_interfaces(ac);
        object_property_set_bool(OBJECT(accel), "one-insn-per-tb",
                                 opt_one_insn_per_tb, &error_abort);
        ac->init_machine(accel, NULL);

        /*
         * Nothing to decide about the page size: it is 16 KiB, fixed, in
         * target/arm/cpu-param.h. These two calls only do something for a
         * target with TARGET_PAGE_BITS_VARY, and calling them anyway keeps
         * this file honest if that ever changes here -- but they must not
         * become the reason a Darwin guest runs on the wrong page size, which
         * is why they are not written as if they mattered.
         */
        host_page_size = qemu_real_host_page_size();
        set_preferred_target_page_bits(ctz32(host_page_size));
        finalize_target_page_bits();

        cpu = cpu_create(type);
        g_free(cpu_type);
    }
    env = cpu_env(cpu);
    cpu_reset(cpu);
    thread_cpu = cpu;
    /* The loader writes the guest registers through env; it is the next commit. */
    (void)env;

    {
        Error *err = NULL;
        qcrypto_init(&err);
        if (err) {
            error_reportf_err(err, "cannot initialize crypto: ");
            exit(1);
        }
    }

    target_environ = envlist_to_environ(envlist, NULL);
    envlist_free(envlist);

    /*
     * The Mach-O loader: find the slice this CPU can run, read the load
     * commands, map the segments, work out the entry point. What it does not
     * do yet is start anything, and the message below names what is missing
     * between here and there.
     */
    {
        DarwinImage im = { };
        DarwinCommpage cp = { };
        const char *why = NULL;
        char **guest_argv;
        uint64_t guest_sp = 0;
        int guest_applec = 0;
        int guest_argc = argc - argi;

        /* Keep argv[0] as supplied. dyld reopens executable_path in the
         * guest namespace, so remove the sysroot at a directory boundary. */
        g_autofree char *root = g_canonicalize_filename(darwin_prefix, NULL);
        g_autofree char *image = g_canonicalize_filename(filename, NULL);
        const char *exec_path = filename;

        if (*darwin_prefix && g_str_has_prefix(image, root) &&
            image[strlen(root)] == '/') {
            exec_path = image + strlen(root);
        }
        guest_argv = g_new(char *, guest_argc + 1);
        guest_argv[0] = (char *)filename;
        memcpy(guest_argv + 1, argv + argi + 1,
               (guest_argc - 1) * sizeof(char *));
        guest_argv[guest_argc] = NULL;

        if (darwin_image_read(&im, filename, &why) != 0) {
            error_report("cannot load %s: %s", filename,
                         why ? why : "no reason given");
            exit(1);
        }
        if (loader_trace) {
            darwin_image_trace(&im);
        }
        if (darwin_image_map(&im, main_image_slide(&im), &why) != 0) {
            error_report("cannot map %s: %s", filename,
                         why ? why : "no reason given");
            exit(1);
        }
        if (loader_trace) {
            darwin_image_trace(&im);
        }

        /*
         * The dylinker, when the program asks for one. XNU loads it during
         * exec, between the main executable and the stack, and enters the
         * process at the *dylinker's* entry, not the program's: a dyld-
         * linked image is started by dyld reading the stack this same
         * process is about to write - argc, argv, envv, the apple strings,
         * and the main image's header at [sp], which is exactly what
         * stack.c lays down for an image with a dylinker. The recorded
         * path is a guest path and resolves under the sysroot; the base is
         * the first address above everything mapped. The seed's dyld is
         * linked at vmaddr 0 and carries no MH_PIC flag - which is not a
         * fixed address but its opposite, the link-edit of a zero-based
         * image that fixes itself up (LC_DYLD_CHAINED_FIXUPS, whose fixups
         * are self-describing and need only the load base). XNU's own
         * placement of dyld moves every exec; a deterministic neighbour of
         * the main image is the same fact without the dice. What
         * self-relocation is worth is measured by running it: dyld's first
         * svc, refused by name below, is what the phase 2 gate reads.
         */
        const DarwinImage *entry_im = &im;
        DarwinImage dyld = { };
        if (darwin_image_has_dylinker(&im)) {
            const char *dyld_path = path(im.dylinker);
            uint64_t low, base = TARGET_PAGE_ALIGN(target_mmap_end());

            if (darwin_image_read(&dyld, dyld_path, &why) != 0) {
                error_report("cannot load the dylinker %s that %s asks "
                             "for: %s", im.dylinker, filename,
                             why ? why : "no reason given");
                exit(1);
            }
            low = dyld.min_vmaddr & (uint64_t)TARGET_PAGE_MASK;
            if (base <= low) {
                error_report("no address above the main image for the "
                             "dylinker %s", im.dylinker);
                exit(1);
            }
            if (darwin_image_map(&dyld, base - low, &why) != 0) {
                error_report("cannot map the dylinker %s: %s", im.dylinker,
                             why ? why : "no reason given");
                exit(1);
            }
            if (!dyld.have_thread) {
                error_report("the dylinker %s has no LC_UNIXTHREAD; a dyld "
                             "entered from LC_MAIN is nobody's contract",
                             im.dylinker);
                exit(1);
            }
            entry_im = &dyld;
            if (loader_trace) {
                darwin_image_trace(&dyld);
            }
        }
        /* XNU maps the commpage when the task is created, before any image
         * byte is faulted. Ordering against the stack below is not load-
         * bearing - the regions are disjoint - but "before the first guest
         * instruction" is: dyld's _mach_init reads the read-only page, and
         * mach_absolute_time reads the mode byte that selects which counter
         * register to execute. */
        if (darwin_commpage_init(ARM_CPU(cpu), DARWIN_GUEST_NCPUS,
                                 DARWIN_GUEST_MEMSIZE, &cp, &why) != 0) {
            error_report("cannot write the commpage for %s: %s", filename,
                         why ? why : "no reason given");
            exit(1);
        }
        if (loader_trace) {
            darwin_commpage_trace(&cp);
        }

        /* XNU enters the comm page and the shared region together, in that
         * order, when the task is created (osfmk/vm/vm_map.c:14138-14140,
         * vm_map_exec -> vm_shared_region_enter). The region is a
         * VM_PROT_NONE placeholder at 0x180000000 until dyld
         * configures it through shared_region_map_and_slide_2_np (unix 536,
         * not implemented yet); darwin_shared_region_check answers the
         * empty-region ENOMEM that tells dyld to go configure it. */
        if (darwin_shared_region_init(&why) != 0) {
            error_report("cannot enter the shared region for %s: %s",
                         filename, why ? why : "no reason given");
            exit(1);
        }
        if (loader_trace) {
            darwin_shared_region_trace();
        }

        if (darwin_stack_build(&im, guest_argv, target_environ, exec_path,
                               &guest_sp, &guest_applec, &why) != 0) {
            error_report("cannot build the stack for %s: %s", filename,
                         why ? why : "no reason given");
            exit(1);
        }
        if (darwin_stack_check(guest_sp,
                               darwin_image_has_dylinker(&im) ? im.mh_addr : 0,
                               guest_argv, target_environ, exec_path,
                               guest_applec, &why) != 0) {
            error_report("the stack written for %s does not read back: %s",
                         filename, why ? why : "no reason given");
            exit(1);
        }
        if (loader_trace) {
            darwin_stack_trace(guest_sp, darwin_image_has_dylinker(&im),
                               exec_path);
        }
        g_free(guest_argv);

        /*
         * The phase line. A program entered through its dylinker runs from
         * dyld's entry, and dyld will ask for things - the first of them
         * refused by name and pc by the dispatch, which is how the next
         * rung of phase 2 gets picked. What cannot run is the leftover:
         * LC_MAIN with no dylinker, an address only dyld computes and no
         * dyld to compute it. The dyld-linked program whose dyld failed to
         * load never reaches here; that refusal is above, naming the
         * dylinker and the reason.
         */
        if (!im.have_thread && !darwin_image_has_dylinker(&im)) {
            error_report("darwin-user: %s has LC_MAIN and no dylinker; "
                         "LC_MAIN is an address only dyld computes, and "
                         "nothing here is dyld", filename);
            exit(1);
        }

        {
            struct target_pt_regs regs = { 0 };
            TaskState *ts = g_new0(TaskState, 1);
            struct image_info *info = g_new0(struct image_info, 1);
            struct task_bprm *bprm = g_new0(struct task_bprm, 1);

            /*
             * The register set at first instruction: pc from LC_UNIXTHREAD
             * plus the slide, sp from the stack just built, everything else
             * zero. XNU zeroes the rest too - what a guest may find in
             * x0..x28 at entry is "undefined", and dyld's _start reads the
             * stack for argc rather than a register - so zeroes are the
             * defined part of the behaviour, not a shortcut past it.
             */
            regs.pc = entry_im->entry_point;
            regs.sp = guest_sp;

            ts->ts_tid = qemu_get_thread_id();
            info->load_bias = im.slide;
            info->entry = entry_im->entry_point;
            info->start_stack = guest_sp;
            /* First address past everything mapped: what the brk grows
             * above, and what the shared cache will be placed against. */
            info->brk = target_mmap_end();
            info->is_pie = im.is_pie;
            /* The gdbstub's qOffsets packet: for a slid Mach-O both halves
             * of Text=/Data= are the slide. */
            info->code_offset = info->data_offset = im.slide;
            bprm->filename = filename;
            ts->info = info;
            ts->bprm = bprm;
            cpu->opaque = ts;

            /*
             * The TCG prologue is generated now, not at -accel init, because
             * it bakes in where guest memory lives and that only became
             * fixed when the last image was mapped - linux-user and bsd-user
             * both do it at exactly this point, for exactly this reason.
             * Without it the first translated block is entered at address
             * zero (measured: a host SIGSEGV at 0x0 inside cpu_tb_exec).
             */
            tcg_prologue_init();

            signal_init();

            if (loader_trace) {
                error_report("starting %s at pc 0x%" PRIx64 " sp 0x%" PRIx64
                             "%s", filename, (uint64_t)regs.pc,
                             (uint64_t)regs.sp,
                             entry_im == &im ? ""
                                              : " (the dylinker's entry)");
            }

            target_cpu_init(env, &regs);
            cpu_loop(env);
        }
    }

    for (wrk = target_environ; *wrk; wrk++) {
        g_free(*wrk);
    }
    g_free(target_environ);

    exit(1);
}

/*
 * Darwin syscall census.
 *
 * Counts the system-call traps a macOS guest actually takes, so we know
 * what a user-mode emulator would have to implement. On Apple silicon every
 * Darwin system call leaves userland through "svc #0x80", and XNU's
 * handle_synchronous()/handle_svc() (osfmk/arm64/sleh.c:2291, xnu-12377)
 * never looks at the svc immediate: the class is the low 32 bits of x16
 * read as a signed int (sleh.c:2304, trap_no < 0 is a Mach trap), with
 * PLATFORM_SYSCALL_TRAP_NO = 0x80000000 (osfmk/arm64/proc_reg.h:2777)
 * checked first. The split below matches that exactly. The "svc #0x81"
 * encoding, the historical iOS Mach selector, matches translation-wise too
 * and takes the same x16-derived class, because the kernel would give it
 * one as well.
 *
 * Kernel-side note: the kernel executes svc #0x80 itself - _preempt_self
 * (osfmk/arm/commpage/commpage_asm.s:490) makes the pfz_exit trap (-58)
 * for the PFZ dequeue loop - so not every count is a userland call. Each
 * site records the svc's pc: kernel text sits at or above
 * 0xfffffe0000000000 and userland (libSystem stubs, the PFZ region) does
 * not, so the reader tells the two apart without the plugin guessing.
 *
 * We match those encodings at translation time and, at execution time,
 * record the call number, the argument registers, and the caller (pc and
 * the link register, which points just after the bl into the libSystem
 * stub).
 *
 * Process attribution: the Darwin TID-ULCB pointer lives in
 * tpidrro_el0, which the aarch64 GDB register interface does not expose,
 * so per-thread attribution is not possible through the plugin register
 * API alone. We attribute to the vCPU index instead and say so in the
 * report.
 *
 * Build: registered in meson, or standalone with
 *   gcc -shared -fPIC -I include -o darwin-census.so \
 *       contrib/plugins/darwin-census.c
 *
 * Usage: -plugin contrib/plugins/darwin-census.so[,out=file][,args=N]
 *
 * Copyright NVIDIA, Inc. 2026
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "qemu-plugin.h"

#include <glib.h>
#include <glib/gprintf.h>
#include <glib/gstdio.h>
#include <inttypes.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

QEMU_PLUGIN_EXPORT int qemu_plugin_version = QEMU_PLUGIN_VERSION;

/* svc #0x80, and the historical iOS Mach selector #0x81. The kernel does
 * not read the immediate; both take the x16 class split below. */
#define SVC_UNIX 0xd4001001u
#define SVC_MACH 0xd4001021u

#define CLASS_UNIX 0
#define CLASS_MACH 1
#define CLASS_PLATFORM 2
#define NUM_CLASS  3
#define CLASS_NAME(c) ((c) == CLASS_UNIX ? "unix" : \
                       (c) == CLASS_MACH ? "mach" : "plat")

/*
 * XNU's own class decode: the low 32 bits of x16 as a signed int, with
 * PLATFORM_SYSCALL_TRAP_NO first (sleh.c:2306, proc_reg.h:2777).
 */
static unsigned int class_of_x16(uint64_t x16)
{
    int32_t trap = (int32_t)(uint32_t)x16;

    if (trap == (int32_t)0x80000000u) {
        return CLASS_PLATFORM;
    }
    return trap < 0 ? CLASS_MACH : CLASS_UNIX;
}

/* Argument registers we snapshot per call (x0..x7 by default). */
#define MAX_ARGS 8

/* Distinct caller sites we remember per (class, number) pair. */
#define MAX_CALLERS 8

/* Registers we need by name from the GDB register list. */
#define MAX_REGS (MAX_ARGS + 2) /* x0..x7, x16, x30 */

static bool opt_dump_args;
static unsigned int opt_args = 6;
static char *opt_out;

struct caller_site {
    gulong pc;  /* the svc itself: kernel text is >= 0xfffffe..., user is not */
    gulong lr;
    gulong count;
};

struct call_key {
    unsigned int class;
    uint64_t number;
};

struct call_stat {
    struct call_key key;
    gulong count;
    gulong caller_count; /* total insertions into sites[] */
    struct caller_site sites[MAX_CALLERS];
    GArray *args;        /* opt_args uint64 samples, guarded by stat->lock */
    GHashTable *selectors; /* x17 -> count for platform-class traps; the
                            * platform selector lives in x17 (nothing else
                            * says which platform call this is), and one
                            * number cannot be the census of a whole class.
                            * Guarded by stat->lock. */
    GMutex lock;
};

static GHashTable *stats;  /* struct call_key -> struct call_stat * */
static GMutex stats_lock;
static gulong class_total[NUM_CLASS];
static GMutex total_lock;
static GArray *vcpu_totals; /* per-vCPU syscall count, grown on demand */

static struct qemu_plugin_register *reg_x16;
static struct qemu_plugin_register *reg_x17;
static struct qemu_plugin_register *reg_lr;
static struct qemu_plugin_register *reg_args[MAX_ARGS];

/*
 * The register scratch buffer is per-thread. vCPU exec callbacks run on the
 * vCPU threads without serialization, and qemu_plugin_read_register appends
 * into the buffer it is handed: one shared buffer let two CPUs trap at once
 * and read 16 bytes for an 8-byte register. (Measured 2026-12-12: XNU's own
 * _preempt_self, osfmk/arm/commpage/commpage_asm.s:490, executes svc #0x80
 * with x16 = -58 (pfz_exit); with 8 vCPUs two of them raced on the shared
 * buffer and the length assert aborted the whole guest.)
 */
static __thread GByteArray *readbuf;

/* ------------------------------------------------------------------ */
/* Helpers                                                            */

static void __attribute__((format(printf, 1, 2)))
report_error(const char *fmt, ...)
{
    va_list ap;
    g_autofree char *msg = NULL;

    va_start(ap, fmt);
    msg = g_strdup_vprintf(fmt, ap);
    va_end(ap);
    g_printerr("darwin-census: %s", msg);
}

/* call_key is 16 bytes, too big for direct hashing: hash its contents. */
static guint key_hash(gconstpointer k)
{
    const struct call_key *key = k;
    guint h = g_int_hash(&key->class);
    return h ^ (guint)(key->number * 2654435761u);
}

static gboolean key_equal(gconstpointer a, gconstpointer b)
{
    const struct call_key *ka = a, *kb = b;
    return ka->class == kb->class && ka->number == kb->number;
}

static struct call_stat *lookup_stat(unsigned int class, uint64_t number)
{
    struct call_key key = { .class = class, .number = number };
    struct call_stat *st;
    struct call_key *k;

    g_mutex_lock(&stats_lock);
    st = g_hash_table_lookup(stats, &key);
    if (!st) {
        st = g_new0(struct call_stat, 1);
        st->key = key;
        g_mutex_init(&st->lock);
        if (opt_dump_args) {
            st->args = g_array_sized_new(false, true, sizeof(guint64),
                                         opt_args);
        }
        k = g_new(struct call_key, 1);
        *k = key;
        g_hash_table_insert(stats, k, st);
    }
    g_mutex_unlock(&stats_lock);
    return st;
}

static uint64_t read_reg(struct qemu_plugin_register *reg)
{
    uint64_t v = 0;
    gsize len;

    if (!readbuf) {
        readbuf = g_byte_array_new();
    }
    g_byte_array_set_size(readbuf, 0);
    if (!qemu_plugin_read_register(reg, readbuf)) {
        return 0;
    }
    /*
     * Every register this plugin reads is 8 bytes. Ask for at most that
     * rather than assert on it: a plugin aborting takes the guest with it,
     * and a census has no right to spend the subject to make its point.
     */
    len = readbuf->len > sizeof(v) ? sizeof(v) : readbuf->len;
    memcpy(&v, readbuf->data, len);
    return GUINT64_FROM_LE(v);
}

static void bump_vcpu_total(unsigned int vcpu_index)
{
    g_mutex_lock(&total_lock);
    if (!vcpu_totals) {
        vcpu_totals = g_array_new(false, true, sizeof(gulong));
    }
    while (vcpu_totals->len <= vcpu_index) {
        gulong zero = 0;
        g_array_append_val(vcpu_totals, zero);
    }
    g_array_index(vcpu_totals, gulong, vcpu_index)++;
    g_mutex_unlock(&total_lock);
}

/* ------------------------------------------------------------------ */
/* Callbacks                                                          */

static void vcpu_insn_exec(unsigned int vcpu_index, void *userdata)
{
    struct call_stat *st;
    uint64_t number, lr, pc, x17 = 0;
    unsigned int class;
    uint64_t args[MAX_ARGS];
    int i, nargs = opt_args;

    if (nargs > MAX_ARGS) {
        nargs = MAX_ARGS;
    }

    number = read_reg(reg_x16);
    lr = read_reg(reg_lr);
    /* pc is the translation-time vaddr of this svc, carried in userdata:
     * the GDB "pc" register reads stale during a TB (it lags to the TB
     * entry, measured 2026-12-12 on the smoke: a svc at +0xc reported the
     * TB's first word), and the svc address is static anyway. */
    pc = (uintptr_t)userdata;
    class = class_of_x16(number);
    number = (uint32_t)number;  /* the kernel keys on the low 32 as well */
    /* Platform traps: x16 says "platform", x17 says which one. Read it for
     * that class only - it is the census's one per-class special case. */
    if (class == CLASS_PLATFORM) {
        x17 = read_reg(reg_x17);
    }
    for (i = 0; i < nargs; i++) {
        args[i] = reg_args[i] ? read_reg(reg_args[i]) : 0;
    }

    st = lookup_stat(class, number);

    g_mutex_lock(&st->lock);
    st->count++;
    if (class == CLASS_PLATFORM) {
        /* One number (0x80000000) cannot be the census of a whole class:
         * the platform call is chosen by x17. Count the selectors. */
        gpointer packed;
        if (!st->selectors) {
            st->selectors = g_hash_table_new(g_direct_hash, g_direct_equal);
        }
        packed = g_hash_table_lookup(st->selectors,
                                     GSIZE_TO_POINTER((gsize)x17));
        g_hash_table_insert(st->selectors, GSIZE_TO_POINTER((gsize)x17),
                            GSIZE_TO_POINTER(GPOINTER_TO_SIZE(packed)
                                             + 1));
    }
    if (st->caller_count < MAX_CALLERS) {
        /* linear probe: new site or existing hit */
        int j;
        for (j = 0; j < st->caller_count; j++) {
            if (st->sites[j].pc == pc) {
                break;
            }
        }
        if (j == st->caller_count) {
            st->sites[j].pc = pc;
            st->sites[j].lr = lr;
            st->caller_count++;
        }
        st->sites[j].count++;
    } else {
        /* table full: fold overflow into the closest bucket we have */
        st->sites[st->caller_count - 1].count++;
    }
    if (opt_dump_args && st->args->len < opt_args) {
        for (i = 0; i < nargs && st->args->len < opt_args; i++) {
            g_array_append_val(st->args, args[i]);
        }
    }
    g_mutex_unlock(&st->lock);

    g_mutex_lock(&total_lock);
    class_total[class]++;
    g_mutex_unlock(&total_lock);

    bump_vcpu_total(vcpu_index);
}

static void vcpu_init(unsigned int vcpu_index, void *userdata)
{
    g_autoptr(GArray) regs = qemu_plugin_get_registers();
    qemu_plugin_reg_descriptor *d;
    int i, a;

    if (!regs->len) {
        report_error("no registers exposed to plugins\n");
        return;
    }

    /*
     * All vCPUs share the same GDB register layout, so we keep one set of
     * handles; resolving on every init is cheap and idempotent.
     */
    for (i = 0; i < regs->len; i++) {
        d = &g_array_index(regs, qemu_plugin_reg_descriptor, i);
        if (!strcmp(d->name, "x16")) {
            reg_x16 = d->handle;
        } else if (!strcmp(d->name, "x17")) {
            reg_x17 = d->handle;
        } else if (!strcmp(d->name, "x30")) {
            reg_lr = d->handle;
        } else {
            for (a = 0; a < MAX_ARGS; a++) {
                char aname[8];
                g_snprintf(aname, sizeof(aname), "x%d", a);
                if (!strcmp(d->name, aname)) {
                    reg_args[a] = d->handle;
                }
            }
        }
    }

    if (!reg_x16) {
        report_error("register x16 not found in GDB register list\n");
    }
}

static void vcpu_tb_trans(struct qemu_plugin_tb *tb, void *userdata)
{
    size_t n = qemu_plugin_tb_n_insns(tb);
    size_t i;

    for (i = 0; i < n; i++) {
        struct qemu_plugin_insn *insn = qemu_plugin_tb_get_insn(tb, i);
        uint32_t insn_word;

        if (qemu_plugin_insn_data(insn, &insn_word, sizeof(insn_word)) !=
            sizeof(insn_word)) {
            continue;
        }

        /* Matching is by encoding; class is x16's, decided at execution. */
        if (insn_word != SVC_UNIX && insn_word != SVC_MACH) {
            continue;
        }

        qemu_plugin_register_vcpu_insn_exec_cb(
            insn, vcpu_insn_exec, QEMU_PLUGIN_CB_R_REGS,
            GSIZE_TO_POINTER((gsize)qemu_plugin_insn_vaddr(insn)));
    }
}

/* ------------------------------------------------------------------ */
/* Report                                                             */

/* descending by count, which the packed value keeps in its high half */
static gint sort_by_packed_count(gconstpointer a, gconstpointer b)
{
    gsize pa = GPOINTER_TO_SIZE(*((gpointer *)a));
    gsize pb = GPOINTER_TO_SIZE(*((gpointer *)b));
    if (pa == pb) {
        return 0;
    }
    return pa > pb ? -1 : 1;
}

static gint sort_by_count(gconstpointer a, gconstpointer b)
{
    const struct call_stat *sa = *(struct call_stat * const *)a;
    const struct call_stat *sb = *(struct call_stat * const *)b;
    if (sa->count != sb->count) {
        return sa->count > sb->count ? -1 : 1;
    }
    if (sa->key.class != sb->key.class) {
        return sa->key.class < sb->key.class ? -1 : 1;
    }
    if (sa->key.number != sb->key.number) {
        return sa->key.number < sb->key.number ? -1 : 1;
    }
    return 0;
}

static void append_to_out(GString *s)
{
    if (opt_out) {
        FILE *f = g_fopen(opt_out, "w");
        if (f) {
            fwrite(s->str, s->len, 1, f);
            fclose(f);
            return;
        }
        report_error("failed to open %s, dumping to qemu log instead\n",
                     opt_out);
    }
    qemu_plugin_outs(s->str);
}

static void emit_report(void)
{
    GPtrArray *arr = g_ptr_array_new();
    GHashTableIter it;
    gpointer k, v;
    GString *s = g_string_new(NULL);
    struct call_stat *st;
    int i;

    g_mutex_lock(&stats_lock);
    g_hash_table_iter_init(&it, stats);
    while (g_hash_table_iter_next(&it, &k, &v)) {
        g_ptr_array_add(arr, v);
    }
    g_mutex_unlock(&stats_lock);
    g_ptr_array_sort(arr, sort_by_count);

    g_string_append_printf(
        s, "darwin-census: unix traps: %lu, mach traps: %lu, plat traps: %lu, "
           "distinct: %u\n",
        class_total[CLASS_UNIX], class_total[CLASS_MACH],
        class_total[CLASS_PLATFORM], arr->len);
    g_string_append(
        s, "darwin-census: attribution is per-vCPU: tpidrro_el0 (the Darwin "
           "TID-ULCB pointer) is not exposed through the aarch64 GDB "
           "register interface, so per-process attribution would need a "
           "gdbstub or memory-reading extension.\n");

    if (vcpu_totals && vcpu_totals->len) {
        g_string_append_printf(s, "darwin-census: per-vcpu totals:");
        for (i = 0; i < (int)vcpu_totals->len; i++) {
            g_string_append_printf(s, " cpu%d=%lu", i,
                                   g_array_index(vcpu_totals, gulong, i));
        }
        g_string_append_c(s, '\n');
    }

    g_string_append(s,
        "  count  class number         svc pc        caller lr      (count)\n");
    for (i = 0; i < (int)arr->len; i++) {
        unsigned int j;
        char numbuf[24];
        st = g_ptr_array_index(arr, i);
        if (st->key.class == CLASS_MACH) {
            g_snprintf(numbuf, sizeof(numbuf), "%" PRId32,
                       (int32_t)st->key.number);
        } else {
            g_snprintf(numbuf, sizeof(numbuf), "%" PRIu32,
                       (uint32_t)st->key.number);
        }
        g_string_append_printf(s, "%7lu  %-4s %5s  0x%012" PRIx64
                               "  0x%012" PRIx64 " (%lu)",
                               st->count, CLASS_NAME(st->key.class),
                               numbuf,
                               st->caller_count ? st->sites[0].pc : 0,
                               st->caller_count ? st->sites[0].lr : 0,
                               st->sites[0].count);
        if (st->caller_count > 1) {
            g_string_append_printf(s, " +%lu more", st->caller_count - 1);
        }
        g_string_append_c(s, '\n');
        for (j = 1; j < st->caller_count && j < 4; j++) {
            g_string_append_printf(s, "                             "
                                   "0x%012" PRIx64 "  0x%012" PRIx64 " (%lu)\n",
                                   st->sites[j].pc, st->sites[j].lr,
                                   st->sites[j].count);
        }
        if (st->args && st->args->len) {
            g_string_append(s, "        args:");
            for (j = 0; j < st->args->len; j++) {
                g_string_append_printf(s, " 0x%" PRIx64,
                                       g_array_index(st->args, guint64, j));
            }
            g_string_append_c(s, '\n');
        }
        if (st->selectors && g_hash_table_size(st->selectors)) {
            /* one packed (count<<32 | selector) per x17 seen; selectors
             * fit in 32 bits (they are commpage offsets), and so do the
             * counts a single run can produce */
            GPtrArray *sels = g_ptr_array_new();
            GHashTableIter sit;
            gpointer sk, sv;
            size_t si, shown;
            g_hash_table_iter_init(&sit, st->selectors);
            while (g_hash_table_iter_next(&sit, &sk, &sv)) {
                gsize sel = GPOINTER_TO_SIZE(sk);
                gsize cnt = GPOINTER_TO_SIZE(sv);
                g_ptr_array_add(sels,
                                GSIZE_TO_POINTER((cnt << 32) | (sel & 0xffffffffu)));
            }
            g_ptr_array_sort(sels, sort_by_packed_count);
            g_string_append(s, "        x17 selectors:");
            shown = sels->len < 32 ? sels->len : 32;
            for (si = 0; si < shown; si++) {
                gsize p = GPOINTER_TO_SIZE(g_ptr_array_index(sels, si));
                g_string_append_printf(s, " 0x%x=%lu", (unsigned)(p & 0xffffffffu),
                                       (gulong)(p >> 32));
            }
            if (sels->len > shown) {
                g_string_append_printf(s, " (+%lu more)",
                                       (gulong)(sels->len - shown));
            }
            g_string_append_c(s, '\n');
            g_ptr_array_free(sels, true);
        }
    }
    append_to_out(s);
    g_string_free(s, true);
    g_ptr_array_free(arr, true);
}

static void plugin_exit(void *p)
{
    emit_report();
}

/* ------------------------------------------------------------------ */
/* Setup                                                              */

static void free_stat(gpointer data)
{
    struct call_stat *st = data;
    if (st->args) {
        g_array_free(st->args, true);
    }
    if (st->selectors) {
        g_hash_table_destroy(st->selectors);
    }
    g_mutex_clear(&st->lock);
    g_free(st);
}

static void free_key(gpointer data)
{
    g_free(data);
}

QEMU_PLUGIN_EXPORT
int qemu_plugin_install(qemu_plugin_id_t id, const qemu_info_t *info,
                        int argc, char **argv)
{
    int i;

    for (i = 0; i < argc; i++) {
        char *opt = argv[i];
        g_auto(GStrv) split = g_strsplit(opt, "=", 2);
        const char *key = split[0];
        const char *val = split[1];

        if (!strcmp(key, "out")) {
            g_free(opt_out);
            opt_out = g_strdup(val);
        } else if (!g_strcmp0(key, "args")) {
            opt_dump_args = true;
            opt_args = val ? strtoul(val, NULL, 0) : 6;
            if (opt_args > MAX_ARGS) {
                opt_args = MAX_ARGS;
            }
        } else if (!g_strcmp0(key, "noargs")) {
            opt_dump_args = false;
        } else {
            report_error("unknown option: %s\n", opt);
            return -1;
        }
    }

    stats = g_hash_table_new_full(key_hash, key_equal, free_key, free_stat);

    qemu_plugin_register_vcpu_init_cb(id, vcpu_init, NULL);
    qemu_plugin_register_vcpu_tb_trans_cb(id, vcpu_tb_trans, NULL);
    qemu_plugin_register_atexit_cb(id, plugin_exit, NULL);
    return 0;
}

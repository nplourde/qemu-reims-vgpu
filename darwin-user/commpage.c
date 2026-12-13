/*
 * The commpage: the page a Darwin process reads instead of asking the kernel.
 *
 * Two pages, both below the main image and the stack, both mapped before the
 * first guest instruction runs.  They are not a QEMU invention and not a
 * convenience: osfmk/arm/cpu_capabilities.h gives every byte an address and
 * osfmk/arm/commpage/commpage.c writes each one at boot, so a guest that has
 * not executed a single instruction already knows the page shift, the CPU
 * count, the cache line size and where the timebase lives.  dyld's _mach_init
 * reads from this region before it has mapped anything, and mach_absolute_time
 * reads a byte here that decides *which counter register it executes* - so a
 * half-filled page is worse than none, and this file exists before cpu_loop.
 *
 * Everything below mirrors what XNU writes, address for address, including the
 * fields it deliberately leaves zero: an anonymous page starts as zeros, which
 * is what the kernel's own writers leave behind for a gettimeofday fast path
 * that must fall back to the syscall (commpage_set_timestamp(0, 0, 0, 0, 0)),
 * for an unrecognised CPU family, and for the whole read-only page outside the
 * four bytes the kernel migrates there.  Where the value describes the CPU
 * rather than the ABI - the capability bits - it is derived from the emulated
 * CPU's own ID registers, the way commpage_init_cpu_capabilities() derives
 * XNU's from the real ones.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "qemu/osdep.h"

#include "qemu/bswap.h"
#include "qemu/error-report.h"
#include "user/mmap.h"
#include "target/arm/cpu-features.h"
#include "qemu.h"
#include "commpage.h"

/* Field offsets, osfmk/arm/cpu_capabilities.h:292-372.  The names track XNU's
 * so that putting the two files side by side is the review. */
#define CP_SIGNATURE          0x000   /* char[16], _COMM_PAGE_SIGNATURELEN 16 */
#define CP_CPU_CAPS64         0x010
#define CP_VERSION            0x01E   /* uint16_t */
#define CP_CPU_CAPS           0x020   /* uint32_t */
#define CP_NCPUS              0x022   /* uint8_t  */
#define CP_PAGE_SHIFT_32      0x024
#define CP_PAGE_SHIFT_64      0x025
#define CP_CACHE_LINESIZE     0x026   /* uint16_t */
#define CP_CPU_CLUSTERS       0x02F
#define CP_ACTIVE_CPUS        0x034
#define CP_PHYSICAL_CPUS      0x035
#define CP_LOGICAL_CPUS       0x036
#define CP_KERNEL_PAGE_SHIFT  0x037
#define CP_MEMORY_SIZE        0x038   /* uint64_t */
#define CP_CPUFAMILY          0x080   /* uint32_t, memcpy() resolver */
#define CP_DEV_FIRM           0x084   /* uint32_t */
#define CP_TIMEBASE_OFFSET    0x088   /* uint64_t */
#define CP_USER_TIMEBASE      0x090   /* uint8_t  */
#define CP_CONT_HWCLOCK       0x091
#define CP_DTRACE_DOF_ENABLED 0x092
#define CP_CPU_TO_CLUSTER     0x200   /* 256 bytes, logical CPU -> cluster */

/* The four fields XNU puts on the read-only page (cpu_capabilities.h:305-339)
 * sit at the same offsets there as their legacy copies do here. */
#define CP_RO_PAGE_SHIFT_32   0x024
#define CP_RO_PAGE_SHIFT_64   0x025
#define CP_RO_KERNEL_SHIFT    0x037
#define CP_RO_DEV_FIRM        0x084

/* cpu_capabilities.h:41-44: which counter mach_absolute_time may read. */
#define USER_TIMEBASE_NONE          0
#define USER_TIMEBASE_SPEC          1  /* CNTVCT_EL0                  */
#define USER_TIMEBASE_NOSPEC        2  /* CNTVCTSS_EL0                */
#define USER_TIMEBASE_NOSPEC_APPLE  3  /* ACNTVCT_EL0, Apple's encoding */

/* _cpu_capabilities bits, cpu_capabilities.h:56-77. */
#define K_HASFEATFP16         0x00000008ULL
#define K_CACHE32             0x00000010ULL
#define K_CACHE64             0x00000020ULL
#define K_CACHE128            0x00000040ULL
#define K_FAST_THREAD_LOCAL   0x00000080ULL
#define K_HASADVSIMD          0x00000100ULL
#define K_HASADVSIMD_HPFPCVT  0x00000200ULL
#define K_HASVFP              0x00000400ULL
#define K_HASEVENT            0x00001000ULL
#define K_HASFMA              0x00002000ULL
#define K_HASFEATFHM          0x00004000ULL
#define K_UP                  0x00008000ULL
#define K_NUMCPUS_SHIFT       16
#define K_HASARMV8CRYPTO      0x01000000ULL
#define K_HASFEATLSE          0x02000000ULL
#define K_HASARMV8CRC32       0x04000000ULL
#define K_HASFEATSHA512       0x80000000ULL
#define K_HASFEATSHA3         0x0000000100000000ULL

/* bsd/sys/commpage.h:36, and commpage.c:115 copies MIN(16, strlen) of it. */
#define CP_SIGNATURE_STRING   "commpage 64-bit"

/* _COMM_PAGE_THIS_VERSION. */
#define CP_THIS_VERSION       3

static void cp_w8(uint64_t addr, uint8_t v)
{
    *(uint8_t *)g2h_untagged(addr) = v;
}

static void cp_w16(uint64_t addr, uint16_t v)
{
    stw_le_p(g2h_untagged(addr), v);
}

static void cp_w32(uint64_t addr, uint32_t v)
{
    stl_le_p(g2h_untagged(addr), v);
}

static void cp_w64(uint64_t addr, uint64_t v)
{
    stq_le_p(g2h_untagged(addr), v);
}

/* The optional-feature half of commpage_init_cpu_capabilities(): the bits that
 * describe what this CPU can do, asked of the CPU we are about to run on
 * rather than asserted from a table. */
static uint64_t cp_capabilities(ARMCPU *cpu, uint8_t ncpus)
{
    uint64_t bits = 0;

    /* Apple silicon ships 64-byte lines and every guest-side consumer of this
     * field (bcopy resolvers, malloc) sizes itself from it. */
    bits |= K_CACHE64;

    /* commpage.c:844-856: the count is in the word as well as at its own byte,
     * and one CPU sets kUP. */
    if (ncpus == 1) {
        bits |= K_UP;
    }
    bits |= (uint64_t)ncpus << K_NUMCPUS_SHIFT;

    /* TPIDRURO for TLS.  Safe because target/arm/helper.c:1260 registers
     * TPIDRRO_EL0 with .access = PL0_R: a guest may read what the bit
     * advertises.  Writing it is the thread phase's job, and it is a write the
     * guest cannot do itself (PL1_W), which is true on real Darwin too. */
    bits |= K_FAST_THREAD_LOCAL;

    /* Every AArch64 CPU this target models has these three. */
    bits |= K_HASVFP | K_HASADVSIMD | K_HASFMA | K_HASEVENT;

    if (cpu_isar_feature(aa64_fp16, cpu)) {
        bits |= K_HASFEATFP16 | K_HASADVSIMD_HPFPCVT;
    }
    if (cpu_isar_feature(aa64_lse, cpu)) {
        bits |= K_HASFEATLSE;
    }
    if (cpu_isar_feature(aa64_crc32, cpu)) {
        bits |= K_HASARMV8CRC32;
    }
    if (cpu_isar_feature(aa64_aes, cpu) && cpu_isar_feature(aa64_sha1, cpu)) {
        bits |= K_HASARMV8CRYPTO;
    }
    return bits;
}

static int cp_map(uint64_t base, const char *name, const char **why)
{
    abi_long r = target_mmap(base, TARGET_PAGE_SIZE, PROT_READ | PROT_WRITE,
                             MAP_PRIVATE | MAP_FIXED | MAP_ANONYMOUS, -1, 0);
    if ((abi_ulong)r != base) {
        *why = name;
        return -1;
    }
    return 0;
}

int darwin_commpage_init(ARMCPU *cpu, uint8_t ncpus, uint64_t memsize,
                         DarwinCommpage *cp, const char **why)
{
    uint64_t caps = cp_capabilities(cpu, ncpus);
    /* Which counter the guest may execute.  2, not Apple's 3: QEMU registers
     * CNTVCTSS_EL0 for EL0 reads (target/arm/helper.c:2521, and the max model
     * sets ID_AA64MMFR0.ELCV to 2 at target/arm/tcg/cpu64.c:1324, which is what
     * gates it), but it has no ACNTVCT_EL0 - S3_4_C15_C10_6 appears nowhere in
     * target/arm - and 3 is the mode that reads that one.  Either way the value
     * is cpu_get_clock() in nanoseconds, so the timebase stays 1:1. */
    const uint8_t timebase = USER_TIMEBASE_NOSPEC;

    if (cp_map(DARWIN_CP_DATA_ADDRESS,
               "the commpage data page could not be mapped at its fixed address",
               why) != 0) {
        return -1;
    }
    if (cp_map(DARWIN_CP_RO_ADDRESS,
               "the commpage read-only page could not be mapped at its fixed address",
               why) != 0) {
        return -1;
    }

    memcpy(g2h_untagged(DARWIN_CP_DATA_ADDRESS + CP_SIGNATURE),
           CP_SIGNATURE_STRING, strlen(CP_SIGNATURE_STRING));
    cp_w16(DARWIN_CP_DATA_ADDRESS + CP_VERSION, CP_THIS_VERSION);
    cp_w64(DARWIN_CP_DATA_ADDRESS + CP_CPU_CAPS64, caps);
    cp_w32(DARWIN_CP_DATA_ADDRESS + CP_CPU_CAPS, (uint32_t)caps);
    cp_w8(DARWIN_CP_DATA_ADDRESS + CP_NCPUS, ncpus);

    /* SIXTEENK_PAGE_SHIFT.  Written twice on purpose: a binary built against
     * layout version 0 reads the legacy offset, and the header switches between
     * them with a #if, so both are live ABI (cpu_capabilities.h:305-330).  The
     * 32-bit shift is the same value; no 32-bit image can load in this guest,
     * so nothing distinguishes them here. */
    cp_w8(DARWIN_CP_DATA_ADDRESS + CP_PAGE_SHIFT_32, TARGET_PAGE_BITS);
    cp_w8(DARWIN_CP_DATA_ADDRESS + CP_PAGE_SHIFT_64, TARGET_PAGE_BITS);
    cp_w8(DARWIN_CP_DATA_ADDRESS + CP_KERNEL_PAGE_SHIFT, TARGET_PAGE_BITS);
    cp_w8(DARWIN_CP_RO_ADDRESS + CP_RO_PAGE_SHIFT_32, TARGET_PAGE_BITS);
    cp_w8(DARWIN_CP_RO_ADDRESS + CP_RO_PAGE_SHIFT_64, TARGET_PAGE_BITS);
    cp_w8(DARWIN_CP_RO_ADDRESS + CP_RO_KERNEL_SHIFT, TARGET_PAGE_BITS);

    cp_w16(DARWIN_CP_DATA_ADDRESS + CP_CACHE_LINESIZE, 64);

    /* One cluster: the guest is told it has ncpus of one kind.  Saying
     * otherwise would promise an E-core/P-core split this emulator does not
     * have, and libplatform's QoS mapping reads it. */
    cp_w8(DARWIN_CP_DATA_ADDRESS + CP_CPU_CLUSTERS, 1);
    cp_w8(DARWIN_CP_DATA_ADDRESS + CP_ACTIVE_CPUS, ncpus);
    cp_w8(DARWIN_CP_DATA_ADDRESS + CP_PHYSICAL_CPUS, ncpus);
    cp_w8(DARWIN_CP_DATA_ADDRESS + CP_LOGICAL_CPUS, ncpus);

    cp_w64(DARWIN_CP_DATA_ADDRESS + CP_MEMORY_SIZE, memsize);

    /* The timebase block: offset 0 and a 1:1 multiplier mean the counter *is*
     * mach_absolute_time, which is what QEMU's CNTVCT_EL0 already returns
     * (target/arm/helper.c registers it PL0_R reading cpu_get_clock()).  The
     * mode byte has to be here before the first mach_absolute_time because 0
     * means "not initialised" and takes the trap path (machine_routines.c:483
     * is what computes it on real hardware). */
    cp_w64(DARWIN_CP_DATA_ADDRESS + CP_TIMEBASE_OFFSET, 0);
    cp_w8(DARWIN_CP_DATA_ADDRESS + CP_USER_TIMEBASE, timebase);

    /* mach_continuous_time has no always-on hardware clock here, and userspace
     * DTRACE DOF is off; both are the values XNU itself publishes when the
     * feature is absent. */
    cp_w8(DARWIN_CP_DATA_ADDRESS + CP_CONT_HWCLOCK, 0);
    cp_w8(DARWIN_CP_DATA_ADDRESS + CP_DTRACE_DOF_ENABLED, 0);

    /* CPUFAMILY_UNKNOWN (mach/machine.h:424) on the read-only page's DEV_FIRM
     * means "no kernel debugger", which is true and is what PE_i_can_has_
     * debugger(NULL) returns on a release kernel. */
    cp_w32(DARWIN_CP_RO_ADDRESS + CP_RO_DEV_FIRM, 0);

    /* Left at zero, on purpose, because that is what XNU leaves it: the
     * CPU family (so the memcpy resolver takes its generic path), the
     * gettimeofday data (so libc falls back to the syscall rather than
     * multiplying a timestamp of 0), the continuous-time bases, and every byte
     * of the read-only page outside the four the kernel migrates there - which
     * includes the bytes dyld is measured reading at +0 and +0x12 (FINDINGS 78):
     * mirroring XNU's own writes answers that read with what Apple answers. */

    if (cp) {
        cp->page_shift = TARGET_PAGE_BITS;
        cp->ncpus = ncpus;
        cp->memsize = memsize;
        cp->timebase_mode = timebase;
        cp->timebase_offset = 0;
        cp->capabilities = caps;
    }
    return 0;
}

void darwin_commpage_trace(const DarwinCommpage *cp)
{
    error_report("commpage: data 0x%" PRIx64 " ro 0x%" PRIx64
                 " page_shift %u ncpus %u memsize 0x%" PRIx64,
                 (uint64_t)DARWIN_CP_DATA_ADDRESS,
                 (uint64_t)DARWIN_CP_RO_ADDRESS,
                 cp->page_shift, cp->ncpus, cp->memsize);
    error_report("commpage: capabilities 0x%" PRIx64
                 " timebase mode %u offset 0x%" PRIx64 " (1:1 with CNTVCT_EL0)",
                 cp->capabilities, cp->timebase_mode, cp->timebase_offset);
}

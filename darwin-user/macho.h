/*
 * Mach-O, as the Darwin user-mode loader has to see it.
 *
 * The on-disk shapes are copied from XNU's EXTERNAL_HEADERS/mach-o/loader.h
 * and fat.h rather than included: those headers are XNU's, they are not in
 * every toolchain this target is built with, and the loader wants the ten
 * structures it parses, not the four hundred the kernel's loader carries.
 * Every number here is from that header (or, for the thread state, from
 * EXTERNAL_HEADERS/mach-o/arm/thread_status.h); the phase 0 census
 * (scripts/darwin-user/macho-census.py) is what says the list is complete for
 * the seed: 600 executables, thirteen load commands, one shape.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#ifndef DARWIN_MACHO_H
#define DARWIN_MACHO_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

#define MH_MAGIC_64     0xfeedfacfu
/* MH_CIGAM_64, the byte-swapped magic, is deliberately not defined here: a
 * big-endian slice is refused by the check above, and naming it would invite
 * someone to swap the bytes and carry on. */
#define FAT_MAGIC       0xcafebabeu
#define FAT_MAGIC_64    0xcafebabfu

struct mach_header_64 {
    uint32_t magic;
    uint32_t cputype;
    uint32_t cpusubtype;
    uint32_t filetype;
    uint32_t ncmds;
    uint32_t sizeofcmds;
    uint32_t flags;
    uint32_t reserved;
};

struct load_command {
    uint32_t cmd;
    uint32_t cmdsize;
};

struct segment_command_64 {
    uint32_t cmd;
    uint32_t cmdsize;
    char     segname[16];
    uint64_t vmaddr;
    uint64_t vmsize;
    uint64_t fileoff;
    uint64_t filesize;
    int32_t  maxprot;
    int32_t  initprot;
    uint32_t nsects;
    uint32_t flags;
};

struct uuid_command {
    uint32_t cmd;
    uint32_t cmdsize;
    uint8_t  uuid[16];
};

/* LC_ID_DYLIB and every LC_*_DYLIB share this; only the name follows. */
struct dylib_command {
    uint32_t cmd;
    uint32_t cmdsize;
    uint32_t name_offset;                   /* to the string, from the command */
    uint32_t timestamp;
    uint32_t current_version;
    uint32_t compatibility_version;
};

struct dylinker_command {
    uint32_t cmd;
    uint32_t cmdsize;
    uint32_t name_offset;
};

/* LC_MAIN: entryoff is an offset into the first __TEXT segment, not an address. */
struct entry_command {
    uint32_t cmd;
    uint32_t cmdsize;
    uint64_t entryoff;
    uint64_t stacksize;
};

/* LC_BUILD_VERSION, and the tool items after it that this loader skips. */
struct build_version_command {
    uint32_t cmd;
    uint32_t cmdsize;
    uint32_t platform;
    uint32_t minos;
    uint32_t sdk;
    uint32_t ntools;
};

/* LC_UNIXTHREAD: the header, then the flavor, then the register array. */
struct thread_command {
    uint32_t cmd;
    uint32_t cmdsize;
    /* uint32_t flavor; uint32_t count; registers... */
};

struct fat_header {
    uint32_t magic;
    uint32_t nfat_arch;
};

struct fat_arch {
    uint32_t cputype;
    uint32_t cpusubtype;
    uint32_t offset;
    uint32_t size;
    uint32_t align;                         /* as a power of two */
};

struct fat_arch_64 {
    uint32_t cputype;
    uint32_t cpusubtype;
    uint64_t offset;
    uint64_t size;
    uint32_t align;
    uint32_t reserved[4];
};

/* cpu types and the subtype encoding. machine.h: the feature bits are not
 * padding - bits 24..27 are the pointer-authentication ABI version and bit 31
 * says the image's pointers are authenticated. */
#define CPU_TYPE_ARM64              0x0100000cu
#define CPU_SUBTYPE_MASK            0xff000000u
#define CPU_SUBTYPE_ARM64E          0x00000002u
#define CPU_SUBTYPE_PTRAUTH_ABI     0x80000000u
#define CPU_SUBTYPE_ARM64_PTRAUTH_SHIFT 24
#define CPU_SUBTYPE_ARM64_PTRAUTH_MASK  0x0f000000u
/* CPU_SUBTYPE_ARM64_PTR_AUTH_VERSION 0 is the PAC the architecture defines,
 * which is what TCG's FEAT_PAuth implements. 1 and above (LLVM's
 * CPU_SUBTYPE_ARM64E_X1, subtype 0x8000000c) are Apple's and are not runnable
 * here, so the loader names them in the refusal instead of trying. */

/* filetypes */
#define MH_EXECUTE_FILETYPE   0x2
#define MH_DYLIB_FILETYPE     0x6
#define MH_DYLINKER_FILETYPE  0x7

/* header flags this loader reads */
#define MH_NOUNDEFS       0x1u
#define MH_DYLDLINK       0x4u
#define MH_PIE            0x200000u

/* load commands */
#define LC_THREAD                0x04u
#define LC_UNIXTHREAD            0x05u
#define LC_SEGMENT_64            0x19u
#define LC_SYMTAB                0x02u
#define LC_DYSYMTAB              0x0bu
#define LC_LOAD_DYLIB            0x0cu
#define LC_ID_DYLIB              0x0du
#define LC_LOAD_DYLINKER         0x0eu
#define LC_ID_DYLINKER           0x0fu
#define LC_LOAD_WEAK_DYLIB       (0x18u | 0x80000000u)
#define LC_REEXPORT_DYLIB        (0x1fu | 0x80000000u)
#define LC_UUID                  0x1bu
#define LC_CODE_SIGNATURE        0x1du
#define LC_SEGMENT_SPLIT_INFO    0x1eu
#define LC_LOAD_DYLINKER_64      LC_LOAD_DYLINKER
#define LC_DYLD_INFO             0x22u
#define LC_DYLD_INFO_ONLY        (0x22u | 0x80000000u)
#define LC_FUNCTION_STARTS       0x26u
#define LC_DYLD_ENVIRONMENT      0x27u
#define LC_MAIN                  (0x28u | 0x80000000u)
#define LC_DATA_IN_CODE          0x29u
#define LC_SOURCE_VERSION        0x2au
#define LC_BUILD_VERSION         0x32u
#define LC_DYLD_EXPORTS_TRIE     (0x33u | 0x80000000u)
#define LC_DYLD_CHAINED_FIXUPS   (0x34u | 0x80000000u)
#define LC_RPATH                 (0x1cu | 0x80000000u)

/* arm_thread_state64, EXTERNAL_HEADERS/mach-o/arm/thread_status.h */
#define DARWIN_ARM_THREAD_STATE64      6
#define DARWIN_ARM_THREAD_STATE64_COUNT 34

/*
 * One segment as the loader understood it. Names are kept to sixteen
 * characters plus a NUL: Mach-O segname is not NUL terminated.
 */
#define DARWIN_MAX_SEGMENTS 16

typedef struct DarwinSegment {
    char     name[17];
    uint64_t vmaddr;
    uint64_t vmsize;
    uint64_t fileoff;
    uint64_t filesize;
    int32_t  maxprot;
    int32_t  initprot;
    /* True once this mapping exists in the guest's address space. */
    bool     mapped;
    /* True for the __PAGEZERO shape: no bytes, no protection, and nothing
     * mapped -- the hole is what protects it, on Darwin as here. */
    bool     hole;
} DarwinSegment;

/*
 * What reading (and then mapping) one Mach-O produced. This is the loader's
 * whole state for one image; the main executable and the dylinker are two of
 * them, which is the phase 2 shape too.
 */
typedef struct DarwinImage {
    char     path[4096];            /* as opened, host path */
    off_t    slice_off;             /* where the slice starts in that file */
    uint64_t file_size;             /* of the slice, not of the fat file */
    bool     fat;

    uint32_t cputype;
    uint32_t cpusubtype;            /* raw, feature bits included */
    uint32_t filetype;
    uint32_t flags;
    uint32_t ncmds;

    bool     is_pie;
    bool     needs_dyld;            /* something above it has to run first */
    char     dylinker[4096];        /* its recorded path, "" if none */
    char     uuid[37];
    char     os_version[24];        /* LC_BUILD_VERSION minos, dotted */

    uint32_t nsegs;
    DarwinSegment seg[DARWIN_MAX_SEGMENTS];
    uint64_t min_vmaddr;            /* of the segments that get mapped */
    uint64_t max_vmaddr;            /* one past the last mapped byte */

    /* Entry: from LC_UNIXTHREAD (an address) or LC_MAIN (a __TEXT offset,
     * which only the dyld that reads LC_MAIN turns into an address). */
    bool     have_thread;
    uint64_t thread_pc;
    uint64_t thread_sp;
    bool     have_main;
    uint64_t main_entryoff;
    uint64_t main_stacksize;

    /* Set by the mapping step. */
    uint64_t slide;
    uint64_t mh_addr;               /* where the mach_header ended up */
    uint64_t entry_point;
    bool     mapped;
} DarwinImage;

/*
 * Read the header and load commands of one Mach-O, selecting the slice this
 * CPU can run. Returns 0, or -1 with *why naming the reason in English. The
 * image is not mapped by this.
 */
int darwin_image_read(DarwinImage *im, const char *path, const char **why);

/*
 * Map the image's segments at `slide`, then again at `slide` for every
 * address in it. `file_size` bounds the file-backed part of each segment; the
 * rest of a segment's vmsize is zero filled, as XNU's pager would.
 */
int darwin_image_map(DarwinImage *im, uint64_t slide, const char **why);

/* Whether something is above this image at run time. Recorded by
 * LC_LOAD_DYLINKER, and it is the condition kern_exec.c uses for writing the
 * mach_header pointer onto the stack. */
static inline bool darwin_image_has_dylinker(const DarwinImage *im)
{
    return im->dylinker[0] != '\0';
}

/* Report what was read and, if it was mapped, where it landed. */
void darwin_image_trace(const DarwinImage *im);

/* True for a subtype this CPU can authenticate and execute. */
bool darwin_cpu_accepts(uint32_t cputype, uint32_t cpusubtype, const char **why);

#endif /* DARWIN_MACHO_H */

/*
 * The shared region: the address space Apple's dyld maps the shared cache
 * into, and the two syscalls that fill it.
 *
 * XNU enters a shared region into every task at exec - vm_map_exec calls
 * vm_commpage_enter and then vm_shared_region_enter (osfmk/vm/vm_map.c:14138-
 * 14140), which inserts a permanent VM_PROT_NONE placeholder covering the
 * whole region so nothing else can grow into it (vm_shared_region.c:2532).
 * The region's place in the address space is fixed per architecture:
 * SHARED_REGION_BASE_ARM64 / SHARED_REGION_SIZE_ARM64, osfmk/mach/shared_region.h:
 * 90-91. This seed needs more space than that revision reserves. The placeholder is then replaced, mapping by mapping,
 * when dyld configures the region through shared_region_map_and_slide_2_np
 * (unix 536); until then a check finds it empty.
 *
 * The protocol, in full from bsd/vm/vm_unix.c:968-1004 (shared_region_check_np)
 * and the file header comment at osfmk/vm/vm_shared_region.c:55-105:
 *
 *   - dyld calls shared_region_check_np(&start). An empty region answers
 *     ENOMEM ("shared region is empty", vm_unix.c:985-999 via
 *     KERN_INVALID_ADDRESS from vm_shared_region_start_address, :1160), and
 *     dyld reads that as "configure it" and calls map_and_slide_2. A region
 *     with no entry at all answers EINVAL; a configured one copies out the
 *     start address of its first mapping.
 *   - The pointer argument carries two sentinels of its own (vm_unix.c:1020-
 *     1035): the value DYLD_VM_END_MWL (-1, osfmk/mach/dyld_pager.h:77) means
 *     "no more map_with_linking in this process", and NULL means "I unmapped
 *     the region, drop your reference".
 *   - After map_and_slide_2 succeeds, dyld issues a final check_np to obtain
 *     the real mapping's address.
 *
 * What is here is the state machine and the placeholder. The filling - 536,
 * the slide info v3/v5 chains at vm_shared_region.c:3347 and :3576, the auth
 * remap - is the next rung of phase 2; until it exists every check answers
 * ENOMEM, which is exactly what an empty region answers, and dyld's attempt
 * to fill the region arrives at the dispatch as unix 536 refused by name.
 *
 * One process per emulator means one region, so the state is a file-scope
 * struct; XNU keys its region queue by (root_dir, cpu, subtype, 64bit, page
 * shift, reslide, driverkit, rsr_version) (vm_shared_region.c:473-489) and
 * this guest has one of every one of those.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "qemu/osdep.h"
#include <sys/mman.h>
#include "qemu/error-report.h"
#include "qemu.h"
#include "errno_defs.h"
#include "user/mmap.h"
#include "bsd/shared_region.h"
#include "bsd/file.h"

/* osfmk/mach/shared_region.h:90-91 and osfmk/mach/dyld_pager.h:77. */
#define DARWIN_SHARED_REGION_BASE_ARM64 0x180000000ULL
/* The 27.2.1 layout spans 0x1cbb28000 bytes before its 0x20000000
 * slide allowance. Round the reservation up to 8 GiB. */
#define DARWIN_SHARED_REGION_SIZE_ARM64 0x200000000ULL
#define DYLD_VM_END_MWL                 (~(uint64_t)0)

static struct {
    bool present;    /* a region was entered at exec, as vm_shared_region_set does */
    bool configured; /* map_and_slide_2 has populated it; nothing can yet */
    uint64_t first_mapping; /* absolute address of the first file mapping, none yet */
} sr = {
    .present = false,
    .configured = false,
    .first_mapping = 0,
};

int
darwin_shared_region_init(const char **why)
{
    abi_long ret;

    if (sr.present) {
        *why = "the region is already entered";
        return -1;
    }

    /* The placeholder, and only the placeholder: VM_PROT_NONE over the whole
     * region, the same entry vm_shared_region_insert_placeholder makes. It
     * commits nothing - it is address space held open so that later mappings
     * (dyld's, through 536) land where dyld said they would. */
    ret = target_mmap(DARWIN_SHARED_REGION_BASE_ARM64,
                      DARWIN_SHARED_REGION_SIZE_ARM64, PROT_NONE,
                      MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    if (ret < 0) {
        *why = "the placeholder mapping failed";
        return -1;
    }

    sr.present = true;
    sr.configured = false;
    return 0;
}

/*
 * shared_region_check_np's body, vm_unix.c:998. Returns the error the syscall
 * hands back: 0 on success with the start address written through `start`,
 * or an errno from errno_defs.h. The caller sets CF from it, the way every
 * returning row here does.
 */
int
darwin_shared_region_check(uint64_t *start)
{
    /* The two sentinel pointer values come before the region lookup: XNU
     * tests them first (vm_unix.c:1020-1035), and they are about the caller,
     * not about the region. */
    if ((uintptr_t)start == DYLD_VM_END_MWL) {
        /* "No more map_with_linking in this process." There is no
         * map_with_linking here to disallow - that is the pre-shared-cache
         * path, and this seed's dyld reaches it only if every rung below
         * fails - so the honest answer is the same one XNU gives: 0. */
        return 0;
    }
    if (!sr.present) {
        /* No shared region at all: vm_unix.c:1094-1096. */
        return TARGET_EINVAL;
    }
    if (start == NULL) {
        /* "I unmapped the region; drop your reference" (vm_unix.c:1032-
         * 1037). One process, one reference: the region is gone, and a later
         * check answers EINVAL the way XNU's would. */
        sr.present = false;
        return 0;
    }
    if (!sr.configured) {
        /* The empty region: KERN_INVALID_ADDRESS from
         * vm_shared_region_start_address (vm_shared_region.c:1160-1163)
         * becomes ENOMEM at vm_unix.c:985-990, and dyld reads it as "go
         * configure the region". */
        return TARGET_ENOMEM;
    }

    *start = sr.first_mapping;
    return 0;
}

void
darwin_shared_region_trace(void)
{
    info_report("darwin-user: shared region 0x%" PRIx64 "+0x%" PRIx64
                " entered%s",
                (uint64_t)DARWIN_SHARED_REGION_BASE_ARM64,
                (uint64_t)DARWIN_SHARED_REGION_SIZE_ARM64,
                sr.configured ? ", configured" : ", empty");
}

/* XNU bsd/vm/vm_unix.c and osfmk/mach/shared_region.h. Decode guest
 * records explicitly, independent of host packing and pointer width. */
#define SR_MAX_FILES 256
#define SR_MAX_MAPS (SR_MAX_FILES * 8)
#define SR_FILE_SIZE 12
#define SR_MAP_SIZE 48
#define SUBCACHE_SIZE 56
#define CACHE_MAP_SIZE 56
#define SR_SLIDE 0x20
#define SR_NOAUTH 0x40
#define SR_TPRO 0x200

typedef struct RegionMap {
    uint64_t address, size, offset, slide_size, slide_address;
    uint32_t maximum, initial;
} RegionMap;

typedef struct SlideCounts {
    uint64_t pages, chains, pointers, authenticated;
} SlideCounts;

/* vm_shared_region_slide_page_v5: a page start is a byte offset, but
 * the next field counts eight-byte words. Walk without rewriting. */
static int check_chains(int fd, const RegionMap *data, const uint8_t *starts,
                        SlideCounts *counts)
{
    g_autofree uint8_t *page = g_malloc(TARGET_PAGE_SIZE);

    for (uint64_t i = 0; i < data->size / TARGET_PAGE_SIZE; i++) {
        unsigned pos = lduw_le_p(starts + i * 2);
        unsigned step;
        int ret;

        counts->pages++;
        if (pos == UINT16_MAX) {
            continue;
        }
        counts->chains++;
        ret = darwin_cache_metadata(fd, data->offset + i * TARGET_PAGE_SIZE,
                                    page, TARGET_PAGE_SIZE);
        if (ret) {
            return ret;
        }
        do {
            uint64_t word;

            if ((pos & 7) || pos > TARGET_PAGE_SIZE - 8) {
                return -TARGET_EBADMACHO;
            }
            word = ldq_le_p(page + pos);
            counts->pointers++;
            counts->authenticated += word >> 63;
            step = ((word >> 52) & 0x7ff) * 8;
            pos += step;
        } while (step);
    }
    return 0;
}

/* Slide metadata lives in a different mapping of the same cache file.
 * Translate its guest address back to a file offset and check the v5
 * header against the data pages it describes. */
static int check_slide(int fd, const RegionMap *maps, unsigned count,
                       const RegionMap *data, uint64_t file_offset,
                       SlideCounts *counts)
{
    g_autofree uint8_t *header = NULL;

    if (data->slide_size != 24 + 2 * (data->size / TARGET_PAGE_SIZE)) {
        return -TARGET_EBADMACHO;
    }

    for (unsigned i = 0; i < count; i++) {
        const RegionMap *m = &maps[i];
        uint64_t delta = data->slide_address - m->address;
        int ret;

        if (delta >= m->size || data->slide_size > m->size - delta) {
            continue;
        }
        if (m->offset + delta != file_offset) {
            return -TARGET_EINVAL;
        }
        header = g_malloc(data->slide_size);
        ret = darwin_cache_metadata(fd, file_offset, header, data->slide_size);
        if (ret) {
            return ret;
        }
        if (ldl_le_p(header) != 5 || ldl_le_p(header + 4) != TARGET_PAGE_SIZE ||
            ldl_le_p(header + 8) != data->size / TARGET_PAGE_SIZE ||
            ldq_le_p(header + 16) != DARWIN_SHARED_REGION_BASE_ARM64) {
            return -TARGET_EBADMACHO;
        }
        return check_chains(fd, data, header + 24, counts);
    }
    return -TARGET_EINVAL;
}

static int check_cache_maps(int fd, const uint8_t *header,
                            const RegionMap *maps, unsigned count,
                            SlideCounts *counts)
{
    /* dyld_cache_header.mappingWithSlideOffset / mappingWithSlideCount */
    uint32_t table = ldl_le_p(header + 312);
    uint64_t limit = ldq_le_p(header + 40);

    if (count != ldl_le_p(header + 316) || table > TARGET_PAGE_SIZE ||
        count > (TARGET_PAGE_SIZE - table) / CACHE_MAP_SIZE) {
        return -TARGET_EBADMACHO;
    }
    for (unsigned i = 0; i < count; i++) {
        const uint8_t *entry = header + table + i * CACHE_MAP_SIZE;
        const RegionMap *m = &maps[i];
        uint64_t flags = ldq_le_p(entry + 40);
        uint32_t max = ldl_le_p(entry + 48);
        uint32_t init = ldl_le_p(entry + 52);

        if (m->address != ldq_le_p(entry) || m->size != ldq_le_p(entry + 8) ||
            m->offset != ldq_le_p(entry + 16) || m->offset > limit ||
            m->size > limit - m->offset || m->slide_size != ldq_le_p(entry + 32) ||
            (max & ~7) || (init & ~max)) {
            return -TARGET_EINVAL;
        }
        if (m->slide_size) {
            int ret = check_slide(fd, maps, count, m, ldq_le_p(entry + 24),
                                  counts);
            if (ret) {
                return ret;
            }
            /* In this seed the 0x44 mappings start with their maximum
             * access. Other const mappings carry VM_PROT_TPRO in max. */
            uint32_t bits = SR_SLIDE | ((flags & 1) ? 0 : SR_NOAUTH);

            init |= bits;
            max |= bits;
            if (flags == 0x44) {
                init = max;
            } else if (flags & 4) {
                max |= SR_TPRO;
            }
        } else if (m->slide_address) {
            return -TARGET_EINVAL;
        }
        if (m->maximum != max || m->initial != init) {
            if (loader_trace) {
                info_report("region request: fd %d map %u protections "
                            "%#x/%#x expected %#x/%#x", fd, i,
                            m->maximum, m->initial, max, init);
            }
            return -TARGET_EINVAL;
        }
    }
    return 0;
}

int darwin_region_request(uint32_t nf, uint64_t files, uint32_t nm,
                          uint64_t maps)
{
    g_autofree RegionMap *plan = NULL;
    g_autofree uint8_t *sub = NULL;
    const uint8_t *first, *main;
    uint64_t span, end = DARWIN_SHARED_REGION_BASE_ARM64;
    unsigned next = 0, slides = 0;
    SlideCounts counts = { 0 };
    int main_fd, ret;

    if (!sr.present || sr.configured || nf < 2 || nf > SR_MAX_FILES ||
        !nm || nm > SR_MAX_MAPS) {
        return -TARGET_EINVAL;
    }
    if (!page_check_range(files, nf * SR_FILE_SIZE, PAGE_VALID | PAGE_READ) ||
        !page_check_range(maps, nm * SR_MAP_SIZE, PAGE_VALID | PAGE_READ)) {
        return -TARGET_EFAULT;
    }
    first = g2h_untagged(files);
    main_fd = ldl_le_p(first);
    main = darwin_cache_header(main_fd);
    if (!main) {
        return -TARGET_EBADF;
    }
    span = ldq_le_p(main + 232);
    if (ldq_le_p(main + 224) != DARWIN_SHARED_REGION_BASE_ARM64 ||
        span > DARWIN_SHARED_REGION_SIZE_ARM64 ||
        ldl_le_p(first + 8) > DARWIN_SHARED_REGION_SIZE_ARM64 - span ||
        ldl_le_p(first + 8) > ldq_le_p(main + 240) ||
        ldl_le_p(main + 396) != nf - 2) {
        return -TARGET_EINVAL;
    }
    sub = g_malloc((nf - 2) * SUBCACHE_SIZE);
    ret = darwin_cache_metadata(main_fd, ldl_le_p(main + 392), sub,
                                (nf - 2) * SUBCACHE_SIZE);
    if (ret) {
        return ret;
    }
    plan = g_new0(RegionMap, nm);
    for (unsigned i = 0; i < nm; i++) {
        const uint8_t *p = g2h_untagged(maps + i * SR_MAP_SIZE);
        RegionMap *m = &plan[i];

        m->address = ldq_le_p(p);
        m->size = ldq_le_p(p + 8);
        m->offset = ldq_le_p(p + 16);
        m->slide_size = ldq_le_p(p + 24);
        m->slide_address = ldq_le_p(p + 32);
        m->maximum = ldl_le_p(p + 40);
        m->initial = ldl_le_p(p + 44);
        /* This cache's tables are ordered by address, with gaps allowed. */
        if (!m->size || ((m->address | m->size | m->offset) & ~TARGET_PAGE_MASK) ||
            m->address < end || m->size > span ||
            m->address - DARWIN_SHARED_REGION_BASE_ARM64 > span - m->size) {
            return -TARGET_EINVAL;
        }
        end = m->address + m->size;
        slides += m->slide_size != 0;
    }
    for (unsigned i = 0; i < nf; i++) {
        const uint8_t *f = first + SR_FILE_SIZE * i;
        int32_t fd = ldl_le_p(f);
        unsigned count = ldl_le_p(f + 4);
        const uint8_t *header;
        RegionMap *m = plan + next;

        if (!count || count > nm - next) {
            return -TARGET_EINVAL;
        }
        next += count;
        if (i == nf - 1) {
            /* fd -1 copies the dynamic configuration from guest memory.
             * sms_file_offset is the source address for this entry. */
            if (fd != -1 || count != 1 || next != nm ||
                m->address - DARWIN_SHARED_REGION_BASE_ARM64 != ldq_le_p(main + 496) ||
                m->size != ldq_le_p(main + 504) || m->size != TARGET_PAGE_SIZE ||
                m->maximum != PROT_READ || m->initial != PROT_READ ||
                m->slide_size || m->slide_address) {
                return -TARGET_EINVAL;
            }
            if (!page_check_range(m->offset, m->size, PAGE_VALID | PAGE_READ)) {
                return -TARGET_EFAULT;
            }
            continue;
        }
        header = darwin_cache_header(fd);
        if (!header) {
            return -TARGET_EBADF;
        }
        if (i) {
            const uint8_t *entry = sub + (i - 1) * SUBCACHE_SIZE;
            if (memcmp(entry, header + 88, 16) ||
                ldq_le_p(entry + 16) != m->address - DARWIN_SHARED_REGION_BASE_ARM64) {
                return -TARGET_EINVAL;
            }
        }
        ret = check_cache_maps(fd, header, m, count, &counts);
        if (ret) {
            return ret;
        }
    }
    if (loader_trace) {
        info_report("region plan: %" PRIu64 " slide pages, %" PRIu64
                    " chains, %" PRIu64 " pointers, %" PRIu64 " authenticated",
                    counts.pages, counts.chains, counts.pointers,
                    counts.authenticated);
        info_report("region plan: %u cache files, %u file mappings, "
                    "%u v5 slide tables, one guest page at %#" PRIx64,
                    nf - 1, nm - 1, slides, plan[nm - 1].address);
    }
    return 0;
}

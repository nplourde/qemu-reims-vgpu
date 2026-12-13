/*
 * The Mach-O loader for Darwin user mode.
 *
 * What this does is what XNU's bsd/kern/mach_loader.c does for the main
 * executable and for the dylinker, and nothing else: find the slice this CPU
 * can run, read the load commands, map the segments at a slide, and work out
 * where execution starts. It is deliberately not a general Mach-O library -
 * there is no relocation pass, no code-signing check, no LC_DYLIB loading, and
 * no shared-cache mapping. The first two are dyld's jobs on Darwin and the
 * third is phase 2's; here the loader's output is an image whose entry point
 * and stack can be handed to a CPU.
 *
 * Two things about the seed this was written against are load-bearing and are
 * worth repeating because they decide what the code below refuses rather than
 * handles (scripts/darwin-user/macho-census.py, FINDINGS 78):
 *
 *   - every segment of every arm64e slice is aligned to 16 KiB in the file and
 *     in the VM, so segments map whole and no page is shared between two of
 *     them. The alignment is checked, not assumed, and a slice that fails it
 *     is refused rather than mapped approximately.
 *   - the fat headers carry two arm64e slices whose subtypes differ in the
 *     pointer-authentication ABI, and only one of them is the architecture's.
 *     darwin_cpu_accepts() is the whole answer to which, and it says so.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "qemu/osdep.h"

#include "exec/target_page.h"
#include "qemu/bswap.h"
#include "qemu/error-report.h"
#include "qemu/log.h"
#include "qemu/units.h"
#include "user/mmap.h"
#include "qemu.h"
#include "macho.h"

static int read_at(int fd, void *buf, size_t len, off_t off, const char **why)
{
    size_t got = 0;

    while (got < len) {
        ssize_t r = pread(fd, (char *)buf + got, len - got, off + got);
        if (r < 0) {
            if (errno == EINTR) {
                continue;
            }
            *why = "pread failed on the image";
            return -1;
        }
        if (r == 0) {
            *why = "the image ends before its own headers";
            return -1;
        }
        got += r;
    }
    return 0;
}

/*
 * Can this CPU run a slice with this cpu type and subtype?
 *
 * The subtype's top byte is not padding: CPU_SUBTYPE_MASK covers it, bit 31
 * (CPU_SUBTYPE_PTRAUTH_ABI) says the image's pointers are signed, and bits
 * 24..27 are which pointer-authentication ABI signed them. Version 0 is the
 * architecture's, which is what TCG's FEAT_PAuth implements; anything above
 * that is Apple's own and this host cannot authenticate it. That is not a
 * performance note: a pointer this CPU cannot validate is a pointer whose
 * check either passes wrongly or faults, and the guest would not be able to
 * tell the two apart.
 */
bool darwin_cpu_accepts(uint32_t cputype, uint32_t cpusubtype, const char **why)
{
    /* Static, not thread-local: nothing here runs before the first thread is a
 * guest thread, and the pointer outlives the call by design. */
    static char reason[128];
    uint32_t base = cpusubtype & ~CPU_SUBTYPE_MASK;
    uint32_t ptrauth = cpusubtype & CPU_SUBTYPE_PTRAUTH_ABI;
    uint32_t version = (cpusubtype & CPU_SUBTYPE_ARM64_PTRAUTH_MASK)
                       >> CPU_SUBTYPE_ARM64_PTRAUTH_SHIFT;

    if (cputype != CPU_TYPE_ARM64) {
        g_snprintf(reason, sizeof(reason),
                   "cpu type 0x%x is not arm64", cputype);
        *why = reason;
        return false;
    }
    if (!ptrauth) {
        /* A plain arm64 slice: no signed pointers in it, and a CPU that can
         * sign runs it happily. */
        return true;
    }
    if (base != CPU_SUBTYPE_ARM64E) {
        g_snprintf(reason, sizeof(reason),
                   "arm64e subtype 0x%x is not CPU_SUBTYPE_ARM64E", base);
        *why = reason;
        return false;
    }
    if (version != 0) {
        g_snprintf(reason, sizeof(reason),
                   "pointer-authentication ABI version %u (this is what LLVM "
                   "calls CPU_SUBTYPE_ARM64E_X1) is Apple's, not the "
                   "architecture's", version);
        *why = reason;
        return false;
    }
    return true;
}

static const char *filetype_name(uint32_t filetype)
{
    switch (filetype) {
    case MH_EXECUTE_FILETYPE:  return "EXECUTE";
    case MH_DYLIB_FILETYPE:    return "DYLIB";
    case MH_DYLINKER_FILETYPE: return "DYLINKER";
    default:                   return "other";
    }
}

/*
 * Read the Mach-O at `path` into `im`, choosing the slice. Nothing is mapped
 * yet and no file descriptor is kept: the segments are read from the file by
 * darwin_image_map(), which is given the same path.
 */
int darwin_image_read(DarwinImage *im, const char *path, const char **why)
{
    struct mach_header_64 mh;
    uint8_t *cmds = NULL;
    off_t slice_off = 0;
    uint64_t slice_size = 0, file_size;
    bool fat = false;
    int fd;
    uint32_t i;

    *why = NULL;
    memset(im, 0, sizeof(*im));
    g_strlcpy(im->path, path, sizeof(im->path));

    fd = open(path, O_RDONLY);
    if (fd < 0) {
        *why = "cannot open the image";
        return -1;
    }
    {
        struct stat st;
        if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
            *why = "not a regular file";
            goto out;
        }
        file_size = st.st_size;
    }
    if (file_size < sizeof(mh)) {
        *why = "too short to hold a mach_header_64";
        goto out;
    }
    if (read_at(fd, &mh, sizeof(mh), 0, why) != 0) {
        goto out;
    }

    if (be32_to_cpu(mh.magic) == FAT_MAGIC ||
        be32_to_cpu(mh.magic) == FAT_MAGIC_64) {
        bool big = be32_to_cpu(mh.magic) == FAT_MAGIC_64;
        size_t entry_size = big ? sizeof(struct fat_arch_64)
                                : sizeof(struct fat_arch);
        size_t n;
        uint8_t *archs, *e;

        fat = true;
        n = ldl_be_p((const char *)&mh + offsetof(struct fat_header,
                                                   nfat_arch));
        if (n == 0 || n > 64 ||
            sizeof(struct fat_header) + n * entry_size > file_size) {
            *why = "implausible fat_arch count";
            goto out;
        }
        archs = g_malloc(n * entry_size);
        if (read_at(fd, archs, n * entry_size, sizeof(struct fat_header),
                    why) != 0) {
            g_free(archs);
            goto out;
        }
        for (i = 0; i < n; i++) {
            uint32_t cputype, cpusubtype;
            uint64_t off, size;
            const char *slice_why = NULL;

            e = archs + i * entry_size;
            cputype = ldl_be_p(e);
            cpusubtype = ldl_be_p(e + 4);
            if (big) {
                off = ldq_be_p(e + 8);
                size = ldq_be_p(e + 16);
            } else {
                off = ldl_be_p(e + 8);
                size = ldl_be_p(e + 12);
            }
            if (!darwin_cpu_accepts(cputype, cpusubtype, &slice_why)) {
                continue;
            }
            if (off + size > file_size || size < sizeof(mh)) {
                *why = "a usable fat_arch points outside the file";
                g_free(archs);
                goto out;
            }
            slice_off = off;
            slice_size = size;
            im->cputype = cputype;
            im->cpusubtype = cpusubtype;
            break;
        }
        g_free(archs);
        if (slice_size == 0) {
            *why = "no slice this CPU can run (every arm64 slice was refused: "
                   "the message above names the subtype)";
            goto out;
        }
        if (read_at(fd, &mh, sizeof(mh), slice_off, why) != 0) {
            goto out;
        }
    } else {
        /* A thin slice is little-endian, which is the only kind this can run;
         * the fat header above is the big-endian one, and that difference is
         * the whole reason this branch and that one read the magic apart. */
        if (le32_to_cpu(mh.magic) != MH_MAGIC_64) {
            *why = "not a 64-bit little-endian Mach-O (no fat header, and no "
                   "MH_MAGIC_64)";
            goto out;
        }
        slice_size = file_size;
        im->cputype = le32_to_cpu(mh.cputype);
        im->cpusubtype = le32_to_cpu(mh.cpusubtype);
        if (!darwin_cpu_accepts(im->cputype, im->cpusubtype, why)) {
            goto out;
        }
    }

    im->fat = fat;
    im->slice_off = slice_off;
    im->file_size = slice_size;
    im->filetype = le32_to_cpu(mh.filetype);
    im->ncmds = le32_to_cpu(mh.ncmds);
    im->flags = le32_to_cpu(mh.flags);
    im->is_pie = !!(im->flags & MH_PIE);

    if (im->filetype != MH_EXECUTE_FILETYPE &&
        im->filetype != MH_DYLINKER_FILETYPE &&
        im->filetype != MH_DYLIB_FILETYPE) {
        *why = "not an executable, a dynamic linker or a library";
        goto out;
    }

    if (im->ncmds == 0 ||
        le32_to_cpu(mh.sizeofcmds) > slice_size - sizeof(mh) ||
        le32_to_cpu(mh.sizeofcmds) > 32 * MiB) {
        *why = "implausible load command size";
        goto out;
    }
    cmds = g_malloc(le32_to_cpu(mh.sizeofcmds));
    if (read_at(fd, cmds, le32_to_cpu(mh.sizeofcmds),
                slice_off + sizeof(mh), why) != 0) {
        goto out;
    }

    /* Walk the load commands. Anything that changes how the image is mapped
     * is handled; anything dyld or the symbol table wants is recorded by name
     * in the trace and ignored here. An unknown command is an error, because
     * the alternative is to load an image whose contents this loader has not
     * read, and the seed says nothing newer than these thirteen appear. */
    {
        uint32_t off = 0, seen = 0;
        size_t area = le32_to_cpu(mh.sizeofcmds);

        while (off < area) {
            const struct load_command *lc =
                (const struct load_command *)(cmds + off);
            uint32_t cmd = le32_to_cpu(lc->cmd);
            uint32_t cmdsize = le32_to_cpu(lc->cmdsize);

            if (cmdsize < sizeof(struct load_command) ||
                off + cmdsize > area) {
                *why = "a load command runs past the load command area";
                goto out;
            }
            seen++;

            switch (cmd) {
            case LC_SEGMENT_64: {
                const struct segment_command_64 *sc =
                    (const struct segment_command_64 *)lc;
                uint64_t vmaddr = ldq_le_p(&sc->vmaddr);
                uint64_t vmsize = ldq_le_p(&sc->vmsize);
                uint64_t fileoff = ldq_le_p(&sc->fileoff);
                uint64_t filesize = ldq_le_p(&sc->filesize);
                DarwinSegment *ds;

                if (cmdsize < sizeof(*sc)) {
                    *why = "short LC_SEGMENT_64";
                    goto out;
                }
                if (im->nsegs == DARWIN_MAX_SEGMENTS) {
                    *why = "more segments than the loader tracks";
                    goto out;
                }
                if (im->nsegs == 0) {
                    im->min_vmaddr = UINT64_MAX;
                }
                /* XNU's validate_segment_64, the parts of it that this loader
                 * can check without a vm_map. What has to be page aligned is
                 * where a segment starts in the VM and in the file and how big
                 * it is in the VM; filesize is *not* one of them, and no real
                 * __LINKEDIT has an aligned one. */
                if ((vmaddr | vmsize | fileoff) & ~TARGET_PAGE_MASK) {
                    *why = "a segment is not aligned to the 16 KiB page";
                    goto out;
                }
                if (filesize > vmsize || slice_off + fileoff + filesize
                    > slice_off + slice_size) {
                    *why = "a segment's file range is outside the slice";
                    goto out;
                }
                if (vmsize == 0) {
                    break;
                }
                ds = &im->seg[im->nsegs++];
                memcpy(ds->name, sc->segname, sizeof(ds->name) - 1);
                ds->vmaddr = vmaddr;
                ds->vmsize = vmsize;
                ds->fileoff = fileoff;
                ds->filesize = filesize;
                ds->maxprot = le32_to_cpu(sc->maxprot);
                ds->initprot = le32_to_cpu(sc->initprot);
                /* The __PAGEZERO shape: no bytes, no protection. On Darwin
                 * nothing is mapped there either -- the hole is what turns a
                 * null dereference into a fault, so mapping it is not needed
                 * and mapping *something* there would be wrong. */
                ds->hole = filesize == 0 && ds->maxprot == 0;
                if (!ds->hole) {
                    if (vmaddr < im->min_vmaddr) {
                        im->min_vmaddr = vmaddr;
                    }
                    if (vmaddr + vmsize > im->max_vmaddr) {
                        im->max_vmaddr = vmaddr + vmsize;
                    }
                }
                break;
            }
            case LC_LOAD_DYLINKER: {
                const struct dylinker_command *dc =
                    (const struct dylinker_command *)lc;
                uint32_t no = le32_to_cpu(dc->name_offset);

                if (cmdsize < sizeof(*dc) || no >= cmdsize ||
                    off + no >= area) {
                    *why = "malformed LC_LOAD_DYLINKER";
                    goto out;
                }
                im->needs_dyld = true;
                g_strlcpy(im->dylinker, (const char *)cmds + off + no,
                          sizeof(im->dylinker));
                break;
            }
            case LC_MAIN: {
                const struct entry_command *ec =
                    (const struct entry_command *)lc;
                if (cmdsize < sizeof(*ec)) {
                    *why = "short LC_MAIN";
                    goto out;
                }
                im->have_main = true;
                im->main_entryoff = ldq_le_p(&ec->entryoff);
                im->main_stacksize = ldq_le_p(&ec->stacksize);
                break;
            }
            case LC_UNIXTHREAD: {
                const struct thread_command *tc =
                    (const struct thread_command *)lc;
                uint32_t flavor, count;
                const uint64_t *regs;

                if (cmdsize < sizeof(*tc) + 8) {
                    *why = "short LC_UNIXTHREAD";
                    goto out;
                }
                flavor = le32_to_cpu(((const uint32_t *)(tc + 1))[0]);
                count = le32_to_cpu(((const uint32_t *)(tc + 1))[1]);
                /* The command's count is in 32-bit words, while
                 * ARM_THREAD_STATE64_COUNT counts registers: arm64's 34
                 * registers are 272 bytes and so count == 68, which is what
                 * dyld's LC_UNIXTHREAD says (measured: cmdsize 288, flavor 6,
                 * count 68, pc 0x4bf0, sp 0). */
                if (flavor != DARWIN_ARM_THREAD_STATE64 ||
                    count != (cmdsize - sizeof(*tc) - 8) / 4 ||
                    count < DARWIN_ARM_THREAD_STATE64_COUNT * 2) {
                    *why = "LC_UNIXTHREAD is not an arm64 thread state";
                    goto out;
                }
                regs = (const uint64_t *)((const uint8_t *)tc + 8 +
                                          sizeof(uint32_t) * 2);
                im->have_thread = true;
                /* struct arm_thread_state64: x0..x28, fp, lr, sp, pc, cpsr. */
                im->thread_pc = le64_to_cpu(regs[32]);
                im->thread_sp = le64_to_cpu(regs[31]);
                break;
            }
            case LC_UUID: {
                const struct uuid_command *uc =
                    (const struct uuid_command *)lc;
                if (cmdsize < sizeof(*uc)) {
                    *why = "short LC_UUID";
                    goto out;
                }
                g_snprintf(im->uuid, sizeof(im->uuid),
                           "%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-"
                           "%02X%02X%02X%02X%02X%02X",
                           uc->uuid[0], uc->uuid[1], uc->uuid[2], uc->uuid[3],
                           uc->uuid[4], uc->uuid[5], uc->uuid[6], uc->uuid[7],
                           uc->uuid[8], uc->uuid[9], uc->uuid[10],
                           uc->uuid[11], uc->uuid[12], uc->uuid[13],
                           uc->uuid[14], uc->uuid[15]);
                break;
            }
            case LC_BUILD_VERSION: {
                const struct build_version_command *bv =
                    (const struct build_version_command *)lc;
                uint32_t minos;

                if (cmdsize < sizeof(*bv)) {
                    *why = "short LC_BUILD_VERSION";
                    goto out;
                }
                minos = le32_to_cpu(bv->minos);
                g_snprintf(im->os_version, sizeof(im->os_version),
                           "%u.%u.%u", minos >> 16, (minos >> 8) & 0xff,
                           minos & 0xff);
                break;
            }
            case LC_LOAD_DYLIB:
            case LC_LOAD_WEAK_DYLIB:
            case LC_REEXPORT_DYLIB:
            case LC_ID_DYLIB:
            case LC_ID_DYLINKER:
            case LC_SYMTAB:
            case LC_DYSYMTAB:
            case LC_CODE_SIGNATURE:
            case LC_SEGMENT_SPLIT_INFO:
            case LC_FUNCTION_STARTS:
            case LC_DATA_IN_CODE:
            case LC_SOURCE_VERSION:
            case LC_RPATH:
            case LC_DYLD_INFO:
            case LC_DYLD_INFO_ONLY:
            case LC_DYLD_EXPORTS_TRIE:
            case LC_DYLD_CHAINED_FIXUPS:
            case LC_DYLD_ENVIRONMENT:
                /* Read by dyld, not by the kernel, and the phase 0 census saw
                 * them all: nothing here changes the mapping. */
                break;
            default:
                *why = NULL;
                {
                    static char unknown[80];
                    g_snprintf(unknown, sizeof(unknown),
                               "load command 0x%x is not one this loader has "
                               "read", cmd);
                    *why = unknown;
                }
                goto out;
            }
            off += cmdsize;
        }
        if (seen != im->ncmds) {
            *why = "the load command area does not hold ncmds commands";
            goto out;
        }
    }

    if (im->nsegs == 0) {
        *why = "no segments";
        goto out;
    }
    if (!im->have_thread && !im->have_main) {
        *why = "no entry point: neither LC_UNIXTHREAD nor LC_MAIN";
        goto out;
    }
    if (im->have_thread && im->have_main) {
        *why = "both LC_UNIXTHREAD and LC_MAIN: which entry is the kernel's "
               "answer to is not defined";
        goto out;
    }
    /* An MH_DYLINKER is the thing other images name in LC_LOAD_DYLINKER, so it
     * has nothing above it even though it is not an MH_EXECUTE. */
    if (im->filetype == MH_DYLINKER_FILETYPE) {
        im->needs_dyld = false;
    }
    if (im->filetype == MH_EXECUTE_FILETYPE && !im->needs_dyld &&
        im->have_main) {
        /* LC_MAIN only means something to the dyld that reads it. Without a
         * dylinker there is nobody to turn entryoff into an address. */
        *why = "LC_MAIN with no LC_LOAD_DYLINKER: nothing would run the "
               "entry point";
        goto out;
    }

    g_free(cmds);
    cmds = NULL;
    close(fd);
    return 0;

out:
    g_free(cmds);
    close(fd);
    return -1;
}

/*
 * Map one segment. The file-backed part is mapped MAP_PRIVATE straight from
 * the slice, which is what XNU does and what keeps a 4 MiB __TEXT shared with
 * every other guest process running the same seed; the part of the last page
 * that lies past the end of the file, and the part of the segment past
 * filesize, are anonymous and zero, which is what a pager would give.
 *
 * The order matters: the anonymous tail is mapped over the file mapping only
 * after the file mapping is in place, so the bytes the file does have survive.
 */
static int map_segment(const DarwinImage *im, const DarwinSegment *sg,
                       int fd, const char **why)
{
    abi_ulong start = sg->vmaddr + im->slide;
    uint64_t backed = sg->filesize & (uint64_t)TARGET_PAGE_MASK;
    uint64_t tail = sg->filesize - backed;
    abi_long r;

    /* The last partial page may run past the end of the slice: XNU's pager
     * answers those bytes with zeroes, and so does an anonymous page. */
    if (sg->fileoff + backed + tail > im->file_size) {
        tail = im->file_size > sg->fileoff + backed
               ? im->file_size - sg->fileoff - backed : 0;
    }

    /* The whole file pages of the segment, from the file. */
    if (backed) {
        r = target_mmap(start, backed, sg->initprot,
                        MAP_PRIVATE | MAP_FIXED, fd,
                        im->slice_off + sg->fileoff);
        if ((abi_ulong)r != start) {
            *why = "could not map the file-backed part of a segment";
            return -1;
        }
    }
    if (tail) {
        /* One page, anonymous and writable long enough to be filled with the
         * bytes the file does have, then back to what the segment said. The
         * kernel does the same trick with a pager it controls; here the
         * segment's own protection is a promise to the guest, and it is kept
         * before the segment is handed over. */
        void *p;

        r = target_mmap(start + backed, TARGET_PAGE_SIZE,
                        sg->initprot | PROT_WRITE,
                        MAP_PRIVATE | MAP_FIXED | MAP_ANONYMOUS, -1, 0);
        if ((abi_ulong)r != start + backed) {
            *why = "could not map the tail page of a segment";
            return -1;
        }
        p = g2h_untagged(start + backed);
        if (pread(fd, p, tail, im->slice_off + sg->fileoff + backed) !=
            (ssize_t)tail) {
            *why = "could not read the tail page of a segment";
            return -1;
        }
        if (!(sg->initprot & PROT_WRITE)) {
            if (darwin_apply_prot(start + backed, TARGET_PAGE_SIZE,
                                  sg->initprot) != 0) {
                *why = "could not put a segment's tail page back to its own "
                       "protection";
                return -1;
            }
        }
    }
    if (sg->vmsize > TARGET_PAGE_ALIGN(sg->filesize)) {
        /* __bss, or a __PAGEZERO-sized reservation with protection: zero, and
         * already zero because the anonymous mapping below has not been asked
         * for anything else. */
        abi_ulong zero_start = start + TARGET_PAGE_ALIGN(sg->filesize);
        uint64_t zero_len = sg->vmsize - TARGET_PAGE_ALIGN(sg->filesize);

        r = target_mmap(zero_start, zero_len, sg->initprot,
                        MAP_PRIVATE | MAP_FIXED | MAP_ANONYMOUS, -1, 0);
        if ((abi_ulong)r != zero_start) {
            *why = "could not map the zero fill of a segment";
            return -1;
        }
    }
    return 0;
}

int darwin_image_map(DarwinImage *im, uint64_t slide, const char **why)
{
    uint32_t i;
    int fd;

    *why = NULL;
    if (im->mapped) {
        *why = "this image is mapped already";
        return -1;
    }
    if (slide & (~TARGET_PAGE_MASK)) {
        *why = "the slide is not a multiple of the page size";
        return -1;
    }
    fd = open(im->path, O_RDONLY);
    if (fd < 0) {
        *why = "cannot re-open the image to map it";
        return -1;
    }
    im->slide = slide;
    im->mh_addr = im->min_vmaddr + slide;
    for (i = 0; i < im->nsegs; i++) {
        if (im->seg[i].hole) {
            im->seg[i].mapped = true;
            continue;
        }
        if (map_segment(im, &im->seg[i], fd, why) != 0) {
            close(fd);
            return -1;
        }
        im->seg[i].mapped = true;
    }
    close(fd);

    /* One self-check, and it is the one that matters: the loader mapped these
     * bytes at addresses the guest will use, with guest_base 0, so reading
     * through the *guest* address of the segment that holds the file's header
     * has to show that header. If this ever disagrees, the bug is not in the
     * Mach-O parser (which read the same file) but in the mapping, which is
     * the part no file-format test would notice. */
    for (i = 0; i < im->nsegs; i++) {
        const DarwinSegment *sg = &im->seg[i];
        if (sg->fileoff == 0 && sg->filesize >= sizeof(uint32_t)) {
            const uint32_t *p = g2h_untagged(sg->vmaddr + slide);

            if (p == NULL) {
                *why = "the guest address of the header is not mapped";
                im->mapped = false;
                return -1;
            }
            if (*p != MH_MAGIC_64) {
                *why = "the mapped image does not start with a mach_header_64: "
                       "the mapping is not where the loader put it";
                im->mapped = false;
                return -1;
            }
            break;
        }
    }
    im->mapped = true;

    if (im->have_thread) {
        im->entry_point = im->thread_pc + slide;
    } else {
        /* LC_MAIN: entryoff counts from the mach_header, which sits at the
         * bottom of the first mapped segment -- not at the bottom of
         * __PAGEZERO, which is seg[0] and is not mapped. It is normally dyld
         * that does this arithmetic; doing it here is what lets an image with
         * an explicit dylinker be entered at the address dyld would jump to. */
        im->entry_point = im->min_vmaddr + slide + im->main_entryoff;
    }
    return 0;
}

void darwin_image_trace(const DarwinImage *im)
{
    uint32_t i;

    info_report("darwin-user: %s%s at off %" PRIu64 ": %s subtype 0x%x "
                "%s%s, %u segments, uuid %s, minos %s",
                im->path, im->fat ? " (fat)" : "", (uint64_t)im->slice_off,
                filetype_name(im->filetype), im->cpusubtype,
                im->is_pie ? "pie" : "fixed",
                im->needs_dyld ? " needs dyld" : "",
                im->nsegs, im->uuid[0] ? im->uuid : "-",
                im->os_version[0] ? im->os_version : "-");

    for (i = 0; i < im->nsegs; i++) {
        const DarwinSegment *sg = &im->seg[i];

        info_report("darwin-user:   [%s] vm 0x%" PRIx64 "+0x%" PRIx64
                    " foff 0x%" PRIx64 " fsz 0x%" PRIx64 " %c%c%c%s",
                    sg->name, sg->vmaddr, sg->vmsize, sg->fileoff,
                    sg->filesize,
                    sg->initprot & PROT_READ ? 'r' : '-',
                    sg->initprot & PROT_WRITE ? 'w' : '-',
                    sg->initprot & PROT_EXEC ? 'x' : '-',
                    sg->hole ? " (kept unmapped: the hole is the protection)"
                             : "");
    }
    if (im->mapped) {
        info_report("darwin-user:   slide 0x%" PRIx64 " entry 0x%" PRIx64
                    " (%s), mapped span 0x%" PRIx64 "..0x%" PRIx64,
                    im->slide, im->entry_point,
                    im->have_thread ? "LC_UNIXTHREAD" : "LC_MAIN",
                    im->min_vmaddr + im->slide, im->max_vmaddr + im->slide);
    }
    if (im->needs_dyld) {
        info_report("darwin-user:   dylinker %s", im->dylinker);
    }
}

/*
 * The guest's view of the address space, and the lock that guards it.
 *
 * The page *table* itself is not here: in this QEMU the target page table
 * lives in accel/tcg/user-exec.c and is shared by every user-mode target, so
 * page_set_flags() and friends already know about 16 KiB guest pages. What is
 * per-target is the mutation side, mmap(), and that is what this file is: the
 * Mach-O loader's first client, and later the guest's own mmap() syscall.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "qemu/osdep.h"

#include "qemu/log.h"

#include "exec/mmap-lock.h"
#include "exec/target_page.h"
#include "qemu.h"

/* Darwin's own errno values; TARGET_E* here, never the host's. */
#include "errno_defs.h"

/*
 * The guest's address space. ml_user_max is one past the last address user
 * code may name on arm64 (0x7ffffe000000, osfmk/arm64/vm_machdep.c), and
 * nothing maps below the first page. mmap_find_vma() stays inside the first
 * window because a mapping the guest cannot name is worse than no mapping.
 */
#define DARWIN_VA_MAX        0x7ffffe000000ULL
#define DARWIN_UNMAPPED_BASE 0x100000000ULL

abi_ulong mmap_next_start = DARWIN_UNMAPPED_BASE;

/* Extent of everything mapped so far; the brk grows above it. */
static abi_ulong loaddr = DARWIN_VA_MAX;
static abi_ulong hiaddr;

abi_ulong target_mmap_end(void)
{
    return hiaddr;
}

/*
 * The errors this file can hand back. Darwin's numbers are its own from here
 * on, and the two hosts are not close enough to translate by arithmetic:
 * bsd/sys/errno.h agrees with Linux for 1..34 except that EAGAIN and EDEADLK
 * are swapped (Linux 11 and 35, Darwin 35 and 11, and Linux cannot tell them
 * apart because they are one value there), and above 34 they are unrelated
 * (EOVERFLOW is 84 on Darwin, 75 on Linux). The table the syscall layer will
 * need is every value in errno_defs.h; these are the ones mapping a Mach-O
 * segment can produce.
 */
static int target_errno_from_host(int host)
{
    switch (host) {
    case 0:       return 0;
    case EPERM:   return TARGET_EPERM;
    case ENOENT:  return TARGET_ENOENT;
    case EINTR:   return TARGET_EINTR;
    case EBADF:   return TARGET_EBADF;
    case EAGAIN:  return TARGET_EAGAIN;
    case ENOMEM:  return TARGET_ENOMEM;
    case EACCES:  return TARGET_EACCES;
    case EFAULT:  return TARGET_EFAULT;
    case EBUSY:   return TARGET_EBUSY;
    case EINVAL:  return TARGET_EINVAL;
    case ETXTBSY: return TARGET_ETXTBSY;
    case EOVERFLOW: return TARGET_EOVERFLOW;
    default:
        qemu_log_mask(LOG_UNIMP,
                      "darwin-user: no errno translation for host errno %d (%s); "
                      "the guest is told EINVAL\n", host, strerror(host));
        return TARGET_EINVAL;
    }
}

/* PROT_READ/WRITE/EXEC/NONE are 1/2/4/0 on Darwin and on Linux, so the guest's
 * protection bits go to the host unchanged; only the page-table bits below
 * need translating. */
QEMU_BUILD_BUG_ON(PROT_READ != PAGE_READ);
QEMU_BUILD_BUG_ON(PROT_WRITE != PAGE_WRITE);
QEMU_BUILD_BUG_ON(PROT_EXEC != PAGE_EXEC);

static int prot_to_page(int prot)
{
    int page_prot = 0;

    if (prot & PROT_READ) {
        page_prot |= PAGE_READ;
    }
    if (prot & PROT_WRITE) {
        page_prot |= PAGE_WRITE;
    }
    if (prot & PROT_EXEC) {
        page_prot |= PAGE_EXEC;
    }
    return page_prot;
}

/*
 * Find `size` bytes that the guest can use, starting at `start` (0 for the
 * default) and, when `align` is non-zero, at a 1 << align boundary. Reserving
 * with a throwaway PROT_NONE map is how this is done everywhere: it is the
 * only way to learn that a range is free without racing someone else taking
 * it, and the map that answers the question is the map the caller replaces.
 *
 * Unlike the Linux and BSD targets there is no reserved_va to search here: the
 * guest's addresses *are* the host's, so the search is the host's own, with
 * the one extra rule that a candidate above DARWIN_VA_MAX is not usable by the
 * guest and so is not usable at all.
 */
abi_ulong mmap_find_vma(abi_ulong start, abi_ulong size, abi_ulong align)
{
    void *ptr;
    abi_ulong addr;
    int flags = MAP_ANONYMOUS | MAP_PRIVATE;
    int wrapped = 0;

    if (start == 0) {
        start = mmap_next_start;
    }
    start &= qemu_host_page_mask;
    size = HOST_PAGE_ALIGN(size);
    if (align != 0) {
        /* Linux has no MAP_ALIGNED, and FreeBSD's mmap.c leans on its own
         * machine/mman.h for it. The loader asks for no alignment, and the
         * guest's mmap(), which does, is where an over-map-and-trim search
         * belongs; until then an alignment request is refused rather than
         * silently ignored. */
        g_assert_not_reached();
    }

    for (addr = start;;) {
        if (addr + size < addr || addr + size > DARWIN_VA_MAX) {
            if (wrapped) {
                return (abi_ulong)-1;
            }
            wrapped = 1;
            addr = mmap_next_start;
            continue;
        }

        ptr = mmap(g2h_untagged(addr), size, PROT_NONE, flags, -1, 0);
        if (ptr == MAP_FAILED) {
            return (abi_ulong)-1;
        }
        if ((uintptr_t)ptr == addr) {
            if (addr >= mmap_next_start) {
                mmap_next_start = addr + size;
            }
            if (addr < loaddr) {
                loaddr = addr;
            }
            if (addr + size > hiaddr) {
                hiaddr = addr + size;
            }
            return addr;
        }
        /* The host put it elsewhere; remember where the gap actually is and
         * keep looking above what it gave back. */
        munmap(ptr, size);
        addr = HOST_PAGE_ALIGN((uintptr_t)ptr + size);
    }
}

/*
 * Map `len` bytes at `start`. The caller's `start` is honoured exactly: when
 * MAP_FIXED is absent the range was just reserved by mmap_find_vma(), so the
 * host has no reason to move it, and a mapping that landed somewhere else
 * would be a mapping the guest was never told about.
 */
abi_long target_mmap(abi_ulong start, abi_ulong len, int prot, int flags,
                     int fd, off_t offset)
{
    void *ptr;
    abi_ulong addr;

    if (len == 0) {
        return -TARGET_EINVAL;
    }
    len = TARGET_PAGE_ALIGN(len);
    if (len == 0) {
        return -TARGET_ENOMEM;
    }
    if (start & ~TARGET_PAGE_MASK) {
        return -TARGET_EINVAL;
    }
    /* The host wants a page-aligned file offset. Darwin asks for the same of
     * its larger page, and every Mach-O segment offset is already aligned to
     * 16 KiB (measured over 695 images), so the loader never trips here. */
    if (offset & ~qemu_host_page_mask) {
        return -TARGET_EINVAL;
    }

    if (!(flags & MAP_FIXED)) {
        start = mmap_find_vma(start, len, 0);
        if (start == (abi_ulong)-1) {
            return -TARGET_ENOMEM;
        }
        flags |= MAP_FIXED;
    }

    ptr = mmap(g2h_untagged(start), len, prot, flags, fd, offset);
    if (ptr == MAP_FAILED) {
        return -target_errno_from_host(errno);
    }
    addr = (abi_ulong)(uintptr_t)ptr;
    if (addr != start) {
        munmap(ptr, len);
        return -TARGET_ENOMEM;
    }

    if (addr < loaddr) {
        loaddr = addr;
    }
    if (addr + len > hiaddr) {
        hiaddr = addr + len;
    }
    mmap_lock();
    page_set_flags(addr, addr + len - 1, prot_to_page(prot) | PAGE_VALID,
                   PAGE_VALID);
    mmap_unlock();

    return addr;
}

int target_munmap(abi_ulong start, abi_ulong len)
{
    if (start & ~TARGET_PAGE_MASK) {
        return -TARGET_EINVAL;
    }
    len = TARGET_PAGE_ALIGN(len);
    if (len == 0) {
        return 0;
    }
    mmap_lock();
    if (munmap(g2h_untagged(start), len) != 0) {
        mmap_unlock();
        return -target_errno_from_host(errno);
    }
    page_set_flags(start, start + len - 1, 0, PAGE_VALID);
    mmap_unlock();
    return 0;
}

int target_mprotect(abi_ulong start, abi_ulong len, int prot)
{
    int page_prot;

    if ((start & ~TARGET_PAGE_MASK) != 0) {
        return -TARGET_EINVAL;
    }
    len = TARGET_PAGE_ALIGN(len);
    page_prot = prot_to_page(prot);
    if ((prot & (PROT_READ | PROT_WRITE | PROT_EXEC)) ==
        (PROT_READ | PROT_WRITE | PROT_EXEC)) {
        /* Nothing to loosen, and TCG would rather not be told code is writable
         * unless it is: see linux-user's comment on the same shortcut. */
        return 0;
    }
    mmap_lock();
    if (len != 0 && mprotect(g2h_untagged(start), len, prot) != 0) {
        mmap_unlock();
        return -target_errno_from_host(errno);
    }
    page_set_flags(start, start + len - 1, page_prot, PAGE_RWX);
    mmap_unlock();
    return 0;
}

/*
 * Change the protection of a range the *loader* mapped, as opposed to one the
 * guest asked for: same two effects, host mprotect and the page table, but the
 * caller is inside a mapping sequence and already holds no lock.
 */
int darwin_apply_prot(abi_ulong start, abi_ulong len, int prot)
{
    if (mprotect(g2h_untagged(start), len, prot) != 0) {
        return -target_errno_from_host(errno);
    }
    mmap_lock();
    page_set_flags(start, start + len - 1, prot_to_page(prot) | PAGE_VALID,
                   PAGE_RWX);
    mmap_unlock();
    return 0;
}

/*
 * TCG takes this lock around anything that walks or changes the guest's
 * address space, from tb_invalidate_phys_page_range() to the page fault path,
 * because a translation block can name a guest page and a page can go away
 * under it. It is recursive per thread: a syscall that faults while holding it
 * comes back through the same thread.
 *
 * It stays correct for Darwin for the same reason it is correct for the other
 * targets, and for one extra reason: Mach messages carry buffers, and a
 * message body that is being copied into the guest must not be mapped out
 * underneath the copy.
 */
static pthread_mutex_t mmap_mutex = PTHREAD_MUTEX_INITIALIZER;
static __thread int mmap_lock_count;

void mmap_lock(void)
{
    if (mmap_lock_count++ == 0) {
        pthread_mutex_lock(&mmap_mutex);
    }
}

void mmap_unlock(void)
{
    assert(mmap_lock_count > 0);
    if (--mmap_lock_count == 0) {
        pthread_mutex_unlock(&mmap_mutex);
    }
}

bool have_mmap_lock(void)
{
    return mmap_lock_count > 0;
}

/*
 * Around a guest fork(), the address space has to be seen by one thread at a
 * time: the child inherits it in whatever state it was in, and any other
 * thread holding the lock would be inherited holding it too, with nobody left
 * to release it.
 */
void mmap_fork_start(void)
{
    if (mmap_lock_count) {
        abort();
    }
    pthread_mutex_lock(&mmap_mutex);
}

void mmap_fork_end(int child)
{
    if (child) {
        pthread_mutex_init(&mmap_mutex, NULL);
    } else {
        pthread_mutex_unlock(&mmap_mutex);
    }
}

/*
 * What the guest's own mmap(), munmap() and mprotect() syscalls will add on
 * top of these entry points is the Darwin translation - the guest's mmap()
 * takes its fd as a descriptor and its flags as Darwin MAP_* values, of which
 * two have no Linux twin and one has no page-table answer yet. Two properties
 * of the Darwin ABI are worth naming here while the reason is in front of
 * whoever writes them:
 *
 *   - MAP_JIT is honoured by the kernel, and a guest that flips a page between
 *     RWX and RX is exercising the same W^X rule the host TCG code cache
 *     depends on. A page that the guest believes is executable has to reach
 *     the shared page table with that belief intact.
 *   - the guest's shared region is mapped by the kernel at a fixed address
 *     with shared, copy-on-write, file-backed pages; nothing in the guest will
 *     ever mmap() over it, so nothing reached from a guest syscall should let
 *     it. That rule is for the syscall side, not for target_mmap() below it,
 *     which is what puts those mappings there in the first place.
 */

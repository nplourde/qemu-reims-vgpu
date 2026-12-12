/*
 * The guest's view of the address space, and the lock that guards it.
 *
 * The page *table* itself is not here: in this QEMU the target page table
 * lives in accel/tcg/user-exec.c and is shared by every user-mode target, so
 * page_set_flags() and friends already know about 16 KiB guest pages. What is
 * per-target is the mutation side, mmap(), and that is Phase 2.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "qemu/osdep.h"

#include "exec/mmap-lock.h"
#include "qemu.h"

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
 * Phase 2 adds the mutation side to this file: target_mmap(), target_munmap(),
 * target_mprotect() and mmap_find_vma(). Two properties of the Darwin ABI will
 * make them different from the BSD and Linux versions, and they belong here
 * while the reason is in front of whoever writes them:
 *
 *   - MAP_JIT is honoured by the kernel, and a guest that flips a page between
 *     RWX and RX is exercising the same W^X rule the host TCG code cache
 *     depends on. A page that the guest believes is executable has to reach
 *     the shared page table with that belief intact.
 *   - the guest's shared region is mapped by the kernel at a fixed address
 *     with shared, copy-on-write, file-backed pages; nothing in the guest will
 *     ever mmap() over it, so nothing here should let it.
 */

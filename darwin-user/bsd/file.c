/*
 * Read-only file operations for Darwin dyld. Keep guest descriptors separate
 * from host descriptors and resolve absolute symlinks inside the seed.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include "qemu/osdep.h"
#include <linux/openat2.h>
#include <sys/syscall.h>
#include "qemu/error-report.h"
#include "qemu.h"
#include "errno_defs.h"
#include "bsd/file.h"
#include "bsd/cache-signature.h"
#include "bsd/syscall.h"

#define DARWIN_O_DIRECTORY    0x00100000
#define DARWIN_O_CLOEXEC      0x01000000
#define DARWIN_O_NOFOLLOW_ANY 0x20000000

/* Single-process descriptor table. Zero means unused, otherwise host fd
 * plus one. Descriptors 0..2 are reserved for standard streams. */
static int guest_files[256];
static GBytes *verified_headers[ARRAY_SIZE(guest_files)];
static GBytes *verified_hashes[ARRAY_SIZE(guest_files)];
static int guest_root = -1;

static int file_errno(int err)
{
    switch (err) {
    case EINVAL: return TARGET_EINVAL;
    case EISDIR: return TARGET_EISDIR;
    case EOVERFLOW: return TARGET_EOVERFLOW;
    case EACCES: return TARGET_EACCES;
    case ENOENT: return TARGET_ENOENT;
    case ENOTDIR: return TARGET_ENOTDIR;
    case ELOOP: return TARGET_ELOOP;
    case ENAMETOOLONG: return TARGET_ENAMETOOLONG;
    case EMFILE: return TARGET_EMFILE;
    case ENFILE: return TARGET_ENFILE;
    case EINTR: return TARGET_EINTR;
    case ENOSYS: return TARGET_ENOSYS;
    case ENOMEM: return TARGET_ENOMEM;
    case EPERM: return TARGET_EPERM;
    default: return TARGET_EIO;
    }
}

static char *fd_path(int fd)
{
    g_autofree char *link = g_strdup_printf("/proc/self/fd/%d", fd);

    return g_file_read_link(link, NULL);
}

static int guest_path(uint32_t slot, char **result)
{
    g_autofree char *root = NULL;
    g_autofree char *path = NULL;
    const char *guest;

    if (slot >= ARRAY_SIZE(guest_files) || !guest_files[slot]) {
        return -TARGET_EBADF;
    }
    root = fd_path(guest_root);
    path = fd_path(guest_files[slot] - 1);
    if (!root || !path || !g_str_has_prefix(path, root)) {
        return -TARGET_ENOENT;
    }
    guest = strcmp(root, "/") == 0 ? path : path + strlen(root);
    if (!*guest) {
        guest = "/";
    } else if (*guest != '/') {
        return -TARGET_ENOENT;
    }
    *result = g_strdup(guest);
    return 0;
}

static int install_fd(int fd)
{
    if (fd < 0) {
        return -file_errno(errno);
    }
    for (unsigned slot = 3; slot < ARRAY_SIZE(guest_files); slot++) {
        if (!guest_files[slot]) {
            guest_files[slot] = fd + 1;
            return slot;
        }
    }
    close(fd);
    return -TARGET_EMFILE;
}

int darwin_dup(uint32_t slot)
{
    int copy;

    if (slot >= ARRAY_SIZE(guest_files) || !guest_files[slot]) {
        return -TARGET_EBADF;
    }
    copy = install_fd(fcntl(guest_files[slot] - 1, F_DUPFD_CLOEXEC, 0));
    if (copy >= 0 && verified_headers[slot]) {
        verified_hashes[copy] = g_bytes_ref(verified_hashes[slot]);
        verified_headers[copy] = g_bytes_ref(verified_headers[slot]);
    }
    return copy;
}

/* Return a host descriptor or negative Darwin errno. */
static int lookup_at(int32_t dir, abi_ulong addr, int flags, bool no_symlinks)
{
    char name[DARWIN_MAXPATHLEN];
    g_autofree char *resolved = NULL;
    int err = darwin_copyinstr(addr, name, sizeof(name));
    int fd;
    struct open_how how = {
        .flags = flags | O_CLOEXEC,
        .resolve = RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS,
    };

    if (err) {
        return -err;
    }
    if (loader_trace) {
        info_report("lookup: dir %d path %s", dir, name);
    }
    if (no_symlinks) {
        how.resolve |= RESOLVE_NO_SYMLINKS;
    }
    if (!*darwin_prefix || !name[0]) {
        return -TARGET_ENOENT;
    }
    if (name[0] != '/') {
        g_autofree char *base = NULL;
        struct stat st;

        /* There is no guest working directory yet. Resolve directory
         * descriptors from the guest root so absolute symlinks and ..
         * have the same meaning as for an absolute open. */
        if (dir == DARWIN_AT_FDCWD) {
            return -TARGET_ENOTSUP;
        }
        err = guest_path(dir, &base);
        if (err) {
            return err;
        }
        if (fstat(guest_files[dir] - 1, &st) < 0) {
            return -file_errno(errno);
        }
        if (!S_ISDIR(st.st_mode)) {
            return -TARGET_ENOTDIR;
        }
        resolved = g_build_filename(base, name, NULL);
    }
    if (guest_root < 0) {
        guest_root = open(darwin_prefix, O_PATH | O_DIRECTORY | O_CLOEXEC);
        if (guest_root < 0) {
            return -file_errno(errno);
        }
    }
    fd = syscall(SYS_openat2, guest_root, resolved ? resolved : name,
                 &how, sizeof(how));
    return fd < 0 ? -file_errno(errno) : fd;
}

int darwin_openat(int32_t dir, abi_ulong addr, uint32_t flags)
{
    int fd;

    if (flags & ~(DARWIN_O_CLOEXEC | DARWIN_O_DIRECTORY |
                  DARWIN_O_NOFOLLOW_ANY)) {
        return -TARGET_ENOTSUP;
    }
    fd = lookup_at(dir, addr, flags & DARWIN_O_DIRECTORY ? O_DIRECTORY : 0,
                   flags & DARWIN_O_NOFOLLOW_ANY);
    return fd < 0 ? fd : install_fd(fd);
}

/* XNU bsd/sys/stat.h, user64_stat64. Leave birthtime, BSD flags,
 * generation and spare fields zero when absent from Linux struct stat. */
static int copy_stat64(int fd, abi_ulong out)
{
    struct stat st;
    uint8_t buf[144] = { 0 };

    if (fstat(fd, &st) < 0) {
        return -file_errno(errno);
    }
    if (!page_check_range(out, sizeof(buf), PAGE_VALID | PAGE_WRITE)) {
        return -TARGET_EFAULT;
    }
    stl_le_p(buf, st.st_dev);
    stw_le_p(buf + 4, st.st_mode);
    stw_le_p(buf + 6, st.st_nlink);
    stq_le_p(buf + 8, st.st_ino);
    stl_le_p(buf + 16, st.st_uid);
    stl_le_p(buf + 20, st.st_gid);
    stl_le_p(buf + 24, st.st_rdev);
    stq_le_p(buf + 32, st.st_atim.tv_sec);
    stq_le_p(buf + 40, st.st_atim.tv_nsec);
    stq_le_p(buf + 48, st.st_mtim.tv_sec);
    stq_le_p(buf + 56, st.st_mtim.tv_nsec);
    stq_le_p(buf + 64, st.st_ctim.tv_sec);
    stq_le_p(buf + 72, st.st_ctim.tv_nsec);
    stq_le_p(buf + 96, st.st_size);
    stq_le_p(buf + 104, st.st_blocks);
    stl_le_p(buf + 112, st.st_blksize);
    memcpy(g2h_untagged(out), buf, sizeof(buf));
    return 0;
}

int darwin_pread(uint32_t slot, abi_ulong out, abi_ulong size, int64_t offset)
{
    ssize_t n;

    if (slot >= ARRAY_SIZE(guest_files) || !guest_files[slot]) {
        return -TARGET_EBADF;
    }
    if (offset < 0 || size > INT_MAX) {
        return -TARGET_EINVAL;
    }
    if (!size) {
        return 0;
    }
    if (!page_check_range(out, size, PAGE_VALID | PAGE_WRITE)) {
        return -TARGET_EFAULT;
    }
    n = pread(guest_files[slot] - 1, g2h_untagged(out), size, offset);
    if (n < 0) {
        return -file_errno(errno);
    }
    if (loader_trace) {
        g_autofree char *path = NULL;

        guest_path(slot, &path);
        info_report("pread: fd %u offset %" PRId64 " read %zd path %s",
                    slot, offset, n, path ? path : "<unknown>");
    }
    return n;
}

int darwin_fstat64(uint32_t slot, abi_ulong out)
{
    if (slot >= ARRAY_SIZE(guest_files) || !guest_files[slot]) {
        return -TARGET_EBADF;
    }
    return copy_stat64(guest_files[slot] - 1, out);
}

int darwin_access_exists(abi_ulong addr)
{
    int fd = lookup_at(DARWIN_AT_FDCWD, addr, O_PATH, false);

    if (fd < 0) {
        return fd;
    }
    close(fd);
    return 0;
}

#define DARWIN_AT_SYMLINK_NOFOLLOW_ANY 0x0800

int darwin_fstatat64(int32_t dir, abi_ulong addr, abi_ulong out, uint32_t flags)
{
    int fd, ret;
    int mode = O_PATH;

    if (flags & ~(DARWIN_AT_SYMLINK_NOFOLLOW | DARWIN_AT_SYMLINK_NOFOLLOW_ANY)) {
        return -TARGET_ENOTSUP;
    }
    if (flags & DARWIN_AT_SYMLINK_NOFOLLOW) {
        mode |= O_NOFOLLOW;
    }
    fd = lookup_at(dir, addr, mode, flags & DARWIN_AT_SYMLINK_NOFOLLOW_ANY);
    if (fd < 0) {
        return fd;
    }
    ret = copy_stat64(fd, out);
    close(fd);
    return ret;
}

int darwin_close(uint32_t slot)
{
    int fd;

    if (slot >= ARRAY_SIZE(guest_files) || !guest_files[slot]) {
        return -TARGET_EBADF;
    }
    fd = guest_files[slot] - 1;
    guest_files[slot] = 0;
    g_clear_pointer(&verified_headers[slot], g_bytes_unref);
    g_clear_pointer(&verified_hashes[slot], g_bytes_unref);
    return close(fd) < 0 ? -file_errno(errno) : 0;
}

int darwin_getpath(uint32_t slot, abi_ulong out)
{
    g_autofree char *guest = NULL;
    size_t len;
    int err = guest_path(slot, &guest);

    if (err) {
        return err;
    }
    len = strlen(guest) + 1;
    if (len > DARWIN_MAXPATHLEN) {
        return -TARGET_ENAMETOOLONG;
    }
    if (!page_check_range(out, len, PAGE_VALID | PAGE_WRITE)) {
        return -TARGET_EFAULT;
    }
    memcpy(g2h_untagged(out), guest, len);
    if (loader_trace) {
        info_report("F_GETPATH: %s", guest);
    }
    return 0;
}

/* Keep the main cache identity for fsgetpath after dyld closes its
 * descriptors. The extracted seed view is read-only for this process. */
static struct {
    uint32_t dev;
    uint64_t ino;
    char *path;
} mapped_cache;

void darwin_remember_cache(uint32_t slot)
{
    struct stat st;
    char *path;

    if (darwin_cache_header(slot) &&
        fstat(guest_files[slot] - 1, &st) == 0 && !guest_path(slot, &path)) {
        g_free(mapped_cache.path);
        mapped_cache.dev = st.st_dev;
        mapped_cache.ino = st.st_ino;
        mapped_cache.path = path;
    }
}

/* XNU vfs_syscalls.c:fsgetpath_extended uses fsid.val[0] and returns
 * the length including the NUL. */
int darwin_fsgetpath(abi_ulong out, abi_ulong size, abi_ulong fsid, uint64_t ino)
{
    uint32_t dev;
    g_autofree char *path = NULL;
    size_t len;

    if (!page_check_range(fsid, 8, PAGE_VALID | PAGE_READ)) {
        return -TARGET_EFAULT;
    }
    if (!size || size > 8192) {
        return -TARGET_EINVAL;
    }
    dev = ldl_le_p(g2h_untagged(fsid));
    if (mapped_cache.dev == dev && mapped_cache.ino == ino) {
        path = g_strdup(mapped_cache.path);
    }
    for (unsigned slot = 3; !path && slot < ARRAY_SIZE(guest_files); slot++) {
        struct stat st;
        int err;

        if (!guest_files[slot] || fstat(guest_files[slot] - 1, &st) < 0 ||
            (uint32_t)st.st_dev != dev || st.st_ino != ino) {
            continue;
        }
        err = guest_path(slot, &path);
        if (err) {
            return err;
        }
    }
    if (!path) {
        return -TARGET_ENOENT;
    }
    len = strlen(path) + 1;
    if (len > size) {
        return -TARGET_ENOSPC;
    }
    if (!page_check_range(out, len, PAGE_VALID | PAGE_WRITE)) {
        return -TARGET_EFAULT;
    }
    memcpy(g2h_untagged(out), path, len);
    if (loader_trace) {
        info_report("fsgetpath: %s", path);
    }
    return len;
}

/* XNU bsd/kern/kern_descrip.c copies in three 64-bit fields, then
 * overwrites only fs_file_start with the verified end offset. */
int darwin_addfilesigs_return(uint32_t slot, abi_ulong arg)
{
    uint8_t *fs;
    uint64_t offset, size;
    int ret;

    if (slot >= ARRAY_SIZE(guest_files) || !guest_files[slot]) {
        return -TARGET_EBADF;
    }
    if (!page_check_range(arg, 24, PAGE_VALID | PAGE_READ) ||
        !page_check_range(arg, 8, PAGE_VALID | PAGE_WRITE)) {
        return -TARGET_EFAULT;
    }
    fs = g2h_untagged(arg);
    if (ldq_le_p(fs)) {
        return -TARGET_ENOTSUP;
    }
    offset = ldq_le_p(fs + 8);
    size = ldq_le_p(fs + 16);
    g_clear_pointer(&verified_headers[slot], g_bytes_unref);
    g_clear_pointer(&verified_hashes[slot], g_bytes_unref);
    ret = darwin_verify_cache(guest_files[slot] - 1, offset, size,
                              &verified_headers[slot], &verified_hashes[slot]);
    if (ret) {
        return ret;
    }
    stq_le_p(fs, offset);
    if (loader_trace) {
        info_report("fcntl: verified ad hoc cache fd %u end %" PRIu64,
                    slot, offset);
    }
    return 0;
}

#define DARWIN_MAP_PRIVATE 0x0002
#define DARWIN_MAP_UNIX03  0x40000

/* Map the verified bytes dyld requests for its cache header probe. */
static abi_long map_cache_header(GBytes *header)
{
    abi_long addr;
    int ret;

    if (!header || g_bytes_get_size(header) != TARGET_PAGE_SIZE) {
        return -TARGET_EAUTH;
    }
    addr = target_mmap(0, TARGET_PAGE_SIZE, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (addr < 0) {
        return addr;
    }
    memcpy(g2h_untagged(addr), g_bytes_get_data(header, NULL), TARGET_PAGE_SIZE);
    ret = target_mprotect(addr, TARGET_PAGE_SIZE, PROT_READ | PROT_EXEC);
    if (ret) {
        target_munmap(addr, TARGET_PAGE_SIZE);
        return ret;
    }
    return addr;
}

abi_long darwin_mmap(abi_ulong addr, abi_ulong len, uint32_t prot,
                     uint32_t flags, uint32_t slot, int64_t offset)
{
    struct stat st;

    if (loader_trace) {
        info_report("mmap: addr %#" PRIx64 " size %" PRIu64 " prot %#x "
                    "flags %#x fd %u offset %" PRId64,
                    (uint64_t)addr, (uint64_t)len, prot, flags, slot, offset);
    }
    if ((flags & ~DARWIN_MAP_UNIX03) != DARWIN_MAP_PRIVATE) {
        return -TARGET_ENOTSUP;
    }
    if (slot >= ARRAY_SIZE(guest_files) || !guest_files[slot]) {
        return -TARGET_EBADF;
    }
    if (prot == (PROT_READ | PROT_EXEC) && !offset && len == TARGET_PAGE_SIZE) {
        return map_cache_header(verified_headers[slot]);
    }
    if (prot != PROT_READ) {
        return -TARGET_ENOTSUP;
    }
    if (fstat(guest_files[slot] - 1, &st) < 0) {
        return -file_errno(errno);
    }
    if (!S_ISREG(st.st_mode) || offset < 0 || (offset & ~TARGET_PAGE_MASK) ||
        offset > st.st_size || !len || len > st.st_size - offset) {
        return -TARGET_EINVAL;
    }
    /* A non-fixed address is a hint. Use the target allocator. */
    return target_mmap(0, len, PROT_READ, MAP_PRIVATE, guest_files[slot] - 1,
                       offset);
}

const uint8_t *darwin_cache_header(uint32_t slot)
{
    if (slot >= ARRAY_SIZE(guest_files) || !verified_headers[slot]) {
        return NULL;
    }
    return g_bytes_get_data(verified_headers[slot], NULL);
}

int darwin_cache_metadata(uint32_t slot, uint64_t off, void *out, size_t len)
{
    if (!darwin_cache_header(slot)) {
        return -TARGET_EBADF;
    }
    return darwin_cache_read(guest_files[slot] - 1, verified_hashes[slot],
                             off, out, len);
}

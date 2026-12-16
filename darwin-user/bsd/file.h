/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef DARWIN_USER_BSD_FILE_H
#define DARWIN_USER_BSD_FILE_H

#include "user/abitypes.h"

/* Return the syscall result or a negative Darwin errno. */
#define DARWIN_AT_FDCWD (-2)
#define DARWIN_AT_SYMLINK_NOFOLLOW 0x0020
int darwin_access_exists(abi_ulong addr);
int darwin_openat(int32_t dir, abi_ulong addr, uint32_t flags);
abi_long darwin_mmap(abi_ulong addr, abi_ulong len, uint32_t prot,
                     uint32_t flags, uint32_t slot, int64_t offset);
int darwin_pread(uint32_t slot, abi_ulong out, abi_ulong size, int64_t offset);
int darwin_fstat64(uint32_t slot, abi_ulong out);
int darwin_fstatat64(int32_t dir, abi_ulong addr, abi_ulong out, uint32_t flags);
int darwin_addfilesigs_return(uint32_t slot, abi_ulong arg);
int darwin_dup(uint32_t slot);
int darwin_close(uint32_t slot);
void darwin_remember_cache(uint32_t slot);
int darwin_fsgetpath(abi_ulong out, abi_ulong size, abi_ulong fsid, uint64_t ino);
int darwin_getpath(uint32_t slot, abi_ulong out);

/* Borrowed for the duration of one syscall. */
const uint8_t *darwin_cache_header(uint32_t slot);
int darwin_cache_metadata(uint32_t slot, uint64_t off, void *out, size_t len);

#endif

/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef DARWIN_USER_CACHE_SIGNATURE_H
#define DARWIN_USER_CACHE_SIGNATURE_H

int darwin_verify_cache(int fd, uint64_t offset, uint64_t size,
                        GBytes **header, GBytes **hashes);

/* Recheck the complete pages covering a requested file range. */
int darwin_cache_read(int fd, GBytes *hashes, uint64_t off, void *out, size_t len);

#endif

/*
 * Integrity checks for the arm64e shared cache's ad hoc CodeDirectory.
 * This verifies the embedded hashes, not signer identity or system trust.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include "qemu/osdep.h"
#include "qemu/bswap.h"
#include "qemu/units.h"
#include "errno_defs.h"
#include "bsd/cache-signature.h"

/* XNU osfmk/kern/cs_blobs.h. The seed has one primary CodeDirectory,
 * an empty requirements set and an empty CMS wrapper, in that order. */
#define SUPER_MAGIC 0xfade0cc0
#define CD_MAGIC 0xfade0c02
#define REQUIREMENTS_MAGIC 0xfade0c01
#define CMS_MAGIC 0xfade0b01
#define CD_VERSION 0x20400
#define CS_ADHOC 2
#define SHA256_TYPE 2
#define HASH_LEN 32
#define PAGE_SHIFT 14
#define CACHE_PAGE (1U << PAGE_SHIFT)
#define SUPER_HEADER (12 + 3 * 8)
#define CD_HEADER 88
#define REQ_SIZE 12
#define CMS_SIZE 8

static int read_exact(int fd, uint8_t *buf, size_t size, off_t offset)
{
    while (size) {
        ssize_t n = pread(fd, buf, size, offset);

        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0) {
            return -TARGET_EIO;
        }
        offset += n;
        buf += n;
        size -= n;
    }
    return 0;
}

static bool hash_matches(GChecksum *sha, const uint8_t *data, size_t size,
                         const uint8_t *expected)
{
    uint8_t digest[HASH_LEN];
    gsize len = sizeof(digest);

    g_checksum_reset(sha);
    g_checksum_update(sha, data, size);
    g_checksum_get_digest(sha, digest, &len);
    return memcmp(digest, expected, HASH_LEN) == 0;
}

int darwin_verify_cache(int fd, uint64_t offset, uint64_t size,
                        GBytes **header, GBytes **hashes)
{
    static const char identifier[] = "com.apple.dyld.cache.arm64e.universal";
    const size_t hash_start = CD_HEADER + sizeof(identifier) + 2 * HASH_LEN;
    g_autoptr(GChecksum) sha = g_checksum_new(G_CHECKSUM_SHA256);
    g_autofree uint8_t *blob = NULL;
    g_autofree uint8_t *page = g_malloc(CACHE_PAGE);
    g_autoptr(GBytes) first = NULL;
    struct stat st;
    const uint8_t *cd, *req, *cms;
    size_t pages, cd_size, total;
    int ret;

    /* Derive all bounds from the file extent before following any index.
     * Only whole, 16 KiB-aligned code pages with a 32-bit limit are used. */
    if (fstat(fd, &st) < 0) {
        return -TARGET_EIO;
    }
    if (!S_ISREG(st.st_mode) || !offset || offset > UINT32_MAX ||
        offset % CACHE_PAGE || !size || size > 40 * MiB ||
        offset + size != st.st_size) {
        return -TARGET_EINVAL;
    }
    pages = offset / CACHE_PAGE;
    cd_size = hash_start + pages * HASH_LEN;
    total = SUPER_HEADER + cd_size + REQ_SIZE + CMS_SIZE;
    if (total > size) {
        return -TARGET_EINVAL;
    }
    blob = g_malloc(total);
    ret = read_exact(fd, blob, total, offset);
    if (ret) {
        return ret;
    }
    cd = blob + SUPER_HEADER;
    req = cd + cd_size;
    cms = req + REQ_SIZE;

    if (ldl_be_p(blob) != SUPER_MAGIC || ldl_be_p(blob + 4) != total ||
        ldl_be_p(blob + 8) != 3 ||
        ldl_be_p(blob + 12) != 0 || ldl_be_p(blob + 16) != SUPER_HEADER ||
        ldl_be_p(blob + 20) != 2 || ldl_be_p(blob + 24) != req - blob ||
        ldl_be_p(blob + 28) != 0x10000 || ldl_be_p(blob + 32) != cms - blob ||
        ldl_be_p(req) != REQUIREMENTS_MAGIC || ldl_be_p(req + 4) != REQ_SIZE ||
        ldl_be_p(req + 8) || ldl_be_p(cms) != CMS_MAGIC ||
        ldl_be_p(cms + 4) != CMS_SIZE) {
        return -TARGET_EBADMACHO;
    }
    if (ldl_be_p(cd) != CD_MAGIC || ldl_be_p(cd + 4) != cd_size ||
        ldl_be_p(cd + 8) != CD_VERSION || ldl_be_p(cd + 12) != CS_ADHOC ||
        ldl_be_p(cd + 16) != hash_start || ldl_be_p(cd + 20) != CD_HEADER ||
        ldl_be_p(cd + 24) != 2 || ldl_be_p(cd + 28) != pages ||
        ldl_be_p(cd + 32) != offset || cd[36] != HASH_LEN ||
        cd[37] != SHA256_TYPE || cd[38] || cd[39] != PAGE_SHIFT ||
        memcmp(cd + 40, (uint8_t[32]){0}, 32) ||
        ldq_be_p(cd + 72) > offset || ldq_be_p(cd + 80) ||
        memcmp(cd + CD_HEADER, identifier, sizeof(identifier))) {
        return -TARGET_ENOTSUP;
    }
    /* Slot -1 (Info.plist) is absent. Slot -2 covers the requirements. */
    if (memcmp(cd + hash_start - HASH_LEN, (uint8_t[HASH_LEN]){0}, HASH_LEN) ||
        !hash_matches(sha, req, REQ_SIZE, cd + hash_start - 2 * HASH_LEN)) {
        return -TARGET_EAUTH;
    }
    for (size_t i = 0; i < pages; i++) {
        ret = read_exact(fd, page, CACHE_PAGE, i * CACHE_PAGE);
        if (ret) {
            return ret;
        }
        if (i == 0 && (memcmp(page, "dyld_v1  arm64e", 16) ||
                       ldq_le_p(page + 40) != offset ||
                       ldq_le_p(page + 48) != size)) {
            return -TARGET_EBADMACHO;
        }
        if (!hash_matches(sha, page, CACHE_PAGE,
                          cd + hash_start + i * HASH_LEN)) {
            return -TARGET_EAUTH;
        }
        if (i == 0) {
            first = g_bytes_new(page, CACHE_PAGE);
        }
    }
    *hashes = g_bytes_new(cd + hash_start, pages * HASH_LEN);
    *header = g_steal_pointer(&first);
    return 0;
}

int darwin_cache_read(int fd, GBytes *hashes, uint64_t off, void *out, size_t len)
{
    g_autoptr(GChecksum) sha = g_checksum_new(G_CHECKSUM_SHA256);
    g_autofree uint8_t *page = g_malloc(CACHE_PAGE);
    size_t n;
    const uint8_t *table = g_bytes_get_data(hashes, &n);
    uint64_t limit = (uint64_t)(n / HASH_LEN) * CACHE_PAGE;
    uint8_t *dst = out;

    if (off > limit || len > limit - off) {
        return -TARGET_EINVAL;
    }
    while (len) {
        size_t index = off / CACHE_PAGE;
        size_t skip = off % CACHE_PAGE;
        size_t take = MIN(len, CACHE_PAGE - skip);
        int err = read_exact(fd, page, CACHE_PAGE, off - skip);

        if (err) {
            return err;
        }
        if (!hash_matches(sha, page, CACHE_PAGE, table + index * HASH_LEN)) {
            return -TARGET_EAUTH;
        }
        memcpy(dst, page + skip, take);
        dst += take;
        off += take;
        len -= take;
    }
    return 0;
}

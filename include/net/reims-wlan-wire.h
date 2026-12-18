/*
 * reims-wlan-pci's wire to the host radio helper (reims-wifi-radio), and
 * reims-wlan-pci's guest interface: the constants the guest driver and the
 * device both need.
 *
 * The wire is the helper's `wire.rs`: messages over one SOCK_SEQPACKET
 * socket, each a tag byte then a little-endian body. Keep this file and that
 * one in step; tests/unit/test-reims-wlan-wire.c checks the codecs against
 * the layout both sides promise.
 *
 * This library is free software; you can redistribute it and/or modify it
 * under the terms of the GNU Lesser General Public License as published by
 * the Free Software Foundation; either version 2.1 of the License, or (at
 * your option) any later version.
 */

#ifndef NET_REIMS_WLAN_WIRE_H
#define NET_REIMS_WLAN_WIRE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* The tag byte every message starts with. */
#define REIMS_WLAN_MSG_HELLO         0x01 /* helper to device: version byte */
#define REIMS_WLAN_MSG_TX_FRAMES     0x02 /* device to helper: a frame batch */
#define REIMS_WLAN_MSG_RX_FRAMES     0x03 /* helper to device: a frame batch */
#define REIMS_WLAN_MSG_SET_MAC       0x04 /* device to helper: 6 bytes */
#define REIMS_WLAN_MSG_SET_CHANNEL   0x05 /* device to helper: u16_le */
#define REIMS_WLAN_MSG_GET_STATS     0x06 /* device to helper */
#define REIMS_WLAN_MSG_STATS         0x07 /* helper to device, see below */
#define REIMS_WLAN_MSG_IDENTITY      0x08 /* u32 seq,u8 kind,u8 enable,MAC[6] */
#define REIMS_WLAN_MSG_IDENTITY_RESULT 0x09 /* u32 seq,u32 status */
#define REIMS_WLAN_CAP_IDENTITIES    1

/* Bumped on incompatible change; the helper refuses a mismatched peer. */
#define REIMS_WLAN_WIRE_VERSION      1

/* The largest 802.11 MSDU a frame field can hold. */
#define REIMS_WLAN_MAX_FRAME      2352

/*
 * A frame batch, TX or RX. Body after the tag:
 *   u16_le count, then { u16_le len; uint8_t frame[len]; } repeated.
 * The decoders below stop at the first truncated frame rather than trusting
 * the count, so a hostile peer cannot walk past the message.
 */

/* Puts a little-endian value at p and returns p past it. */
static inline uint8_t *reims_wlan_wire_put16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    return p + 2;
}

static inline uint8_t *reims_wlan_wire_put32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
    return p + 4;
}

static inline uint16_t reims_wlan_wire_get16(const uint8_t *p)
{
    return (uint16_t)(p[0] | (p[1] << 8));
}

static inline uint32_t reims_wlan_wire_get32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline uint64_t reims_wlan_wire_get64(const uint8_t *p)
{
    return (uint64_t)reims_wlan_wire_get32(p) |
           ((uint64_t)reims_wlan_wire_get32(p + 4) << 32);
}

/* A frame batch under construction in the caller's buffer. */
typedef struct ReimsWlanBatch {
    uint8_t *buf;
    size_t cap;
    size_t len;   /* bytes used so far, the tag and count included */
    uint16_t count;
} ReimsWlanBatch;

/*
 * Starts a batch tagged tag in buf (cap bytes), which must hold at least
 * three. Returns false when it does not.
 */
static inline bool reims_wlan_batch_begin(ReimsWlanBatch *b, uint8_t *buf,
                                          size_t cap, uint8_t tag)
{
    if (cap < 3) {
        return false;
    }
    b->buf = buf;
    b->cap = cap;
    b->buf[0] = tag;
    b->buf[1] = 0;
    b->buf[2] = 0;
    b->len = 3;
    b->count = 0;
    return true;
}

/*
 * Appends one frame; returns false, having changed nothing, when the frame
 * is empty or too long, or when buf has no room left for it.
 */
static inline bool reims_wlan_batch_add(ReimsWlanBatch *b,
                                        const uint8_t *frame, size_t len)
{
    if (len == 0 || len > REIMS_WLAN_MAX_FRAME ||
        b->len + 2 + len > b->cap) {
        return false;
    }
    reims_wlan_wire_put16(b->buf + b->len, (uint16_t)len);
    memcpy(b->buf + b->len + 2, frame, len);
    b->len += 2 + len;
    b->count++;
    return true;
}

/* Backfills the count; returns the message's length for one send. */
static inline size_t reims_wlan_batch_end(ReimsWlanBatch *b)
{
    reims_wlan_wire_put16(b->buf + 1, b->count);
    return b->len;
}

/* An iterator over a received batch, the truncation-safe decoder. */
typedef struct ReimsWlanBatchIter {
    const uint8_t *p;
    size_t left;
    uint16_t remaining;
    /* The current frame, valid after each reims_wlan_batch_next(). */
    const uint8_t *frame;
    size_t frame_len;
} ReimsWlanBatchIter;

/*
 * Starts at msg, a whole received message (tag byte included). A message
 * too short to hold even a count starts an iterator that yields nothing.
 */
static inline void reims_wlan_batch_iter(ReimsWlanBatchIter *it,
                                         const uint8_t *msg, size_t len)
{
    if (len < 3) {
        it->p = NULL;
        it->left = 0;
        it->remaining = 0;
    } else {
        it->p = msg + 3;
        it->left = len - 3;
        it->remaining = reims_wlan_wire_get16(msg + 1);
    }
    it->frame = NULL;
    it->frame_len = 0;
}

/* The next frame, or false at the end or the first truncated frame. */
static inline bool reims_wlan_batch_next(ReimsWlanBatchIter *it)
{
    size_t len;

    if (it->remaining == 0 || it->left < 2) {
        return false;
    }
    len = reims_wlan_wire_get16(it->p);
    if (len + 2 > it->left) {
        it->remaining = 0;
        return false;
    }
    it->frame = it->p + 2;
    it->frame_len = len;
    it->p += 2 + len;
    it->left -= 2 + len;
    it->remaining--;
    return true;
}

/* The Stats body: four u64 counters, then u16 channel and u8 registered. */
#define REIMS_WLAN_STATS_LEN 35

#endif /* NET_REIMS_WLAN_WIRE_H */

/*
 * Tests for the reims-wlan-pci radio wire codec
 * (include/net/reims-wlan-wire.h). The device side of the framing lives in
 * hw/net/reims-wlan-pci.c; the other side is the reims-wifi-radio helper's
 * Rust wire.rs, whose own tests check the same byte layout from the other
 * language.
 *
 * This work is licensed under the terms of the GNU GPL, version 2 or later.
 * See the COPYING file in the top-level directory.
 */

#include <glib.h>
#include "net/reims-wlan-wire.h"

/* A batch of two frames round-trips through the iterator. */
static void test_batch_roundtrip(void)
{
    uint8_t buf[64];
    uint8_t one[] = { 0xd0, 0x00, 0x11 };
    uint8_t two[] = { 0x80, 0x01 };
    ReimsWlanBatch batch;
    ReimsWlanBatchIter it;
    size_t len;

    g_assert(reims_wlan_batch_begin(&batch, buf, sizeof buf,
                                    REIMS_WLAN_MSG_TX_FRAMES));
    g_assert(reims_wlan_batch_add(&batch, one, sizeof one));
    g_assert(reims_wlan_batch_add(&batch, two, sizeof two));
    len = reims_wlan_batch_end(&batch);

    /* tag, count, then {len, bytes} twice */
    g_assert_cmpuint(len, ==, 3 + (2 + 3) + (2 + 2));
    g_assert_cmpuint(buf[0], ==, REIMS_WLAN_MSG_TX_FRAMES);
    g_assert_cmpuint(reims_wlan_wire_get16(buf + 1), ==, 2);

    reims_wlan_batch_iter(&it, buf, len);
    g_assert(reims_wlan_batch_next(&it));
    g_assert_cmpuint(it.frame_len, ==, sizeof one);
    g_assert_cmpmem(it.frame, it.frame_len, one, sizeof one);
    g_assert(reims_wlan_batch_next(&it));
    g_assert_cmpmem(it.frame, it.frame_len, two, sizeof two);
    g_assert(!reims_wlan_batch_next(&it));
}

/* A batch that claims more frames than the message holds yields what it
 * can and stops, never walking past the buffer. */
static void test_batch_truncated(void)
{
    uint8_t buf[] = { REIMS_WLAN_MSG_RX_FRAMES, 3, 0, 2, 0, 0xaa, 0xbb, 5, 0 };
    ReimsWlanBatchIter it;

    /* count says three; one whole frame and one truncated one are there. */
    reims_wlan_batch_iter(&it, buf, sizeof buf);
    g_assert(reims_wlan_batch_next(&it));
    g_assert_cmpuint(it.frame_len, ==, 2);
    g_assert(!reims_wlan_batch_next(&it));
}

/* A frame longer than the batch's remaining bytes is refused, not added. */
static void test_batch_no_room(void)
{
    uint8_t buf[8];
    uint8_t frame[64] = { 0 };
    ReimsWlanBatch batch;

    g_assert(reims_wlan_batch_begin(&batch, buf, sizeof buf,
                                    REIMS_WLAN_MSG_TX_FRAMES));
    g_assert(!reims_wlan_batch_add(&batch, frame, sizeof frame));
    /* An empty frame is a bug, not a no-op. */
    g_assert(!reims_wlan_batch_add(&batch, frame, 0));
}

/* A batch over the largest possible frame is refused at add time. */
static void test_batch_frame_too_long(void)
{
    uint8_t buf[REIMS_WLAN_MAX_FRAME + 8];
    static uint8_t frame[REIMS_WLAN_MAX_FRAME + 1];
    ReimsWlanBatch batch;

    g_assert(reims_wlan_batch_begin(&batch, buf, sizeof buf,
                                    REIMS_WLAN_MSG_TX_FRAMES));
    g_assert(!reims_wlan_batch_add(&batch, frame, REIMS_WLAN_MAX_FRAME + 1));
    g_assert(reims_wlan_batch_add(&batch, frame, REIMS_WLAN_MAX_FRAME));
}

int main(int argc, char **argv)
{
    g_test_init(&argc, &argv, NULL);
    g_test_add_func("/reims-wlan-wire/roundtrip", test_batch_roundtrip);
    g_test_add_func("/reims-wlan-wire/truncated", test_batch_truncated);
    g_test_add_func("/reims-wlan-wire/no-room", test_batch_no_room);
    g_test_add_func("/reims-wlan-wire/frame-too-long",
                    test_batch_frame_too_long);
    return g_test_run();
}

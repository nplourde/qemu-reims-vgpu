/*
 * The MT7921 LE advertising gate workaround's state machine: which
 * address command a set still misses, when an enable takes a replay, and
 * which completions the guest must not see.
 *
 * Copyright (c) 2026
 *
 * This work is licensed under the terms of the GNU GPL, version 2 or later.
 * See the COPYING file in the top-level directory.
 */

#include "qemu/osdep.h"
#include "hw/usb/mtk-adv.h"

/* an HCI command as the device's class OUT request hands it over */
static size_t cmd(uint8_t *buf, uint16_t opcode, const uint8_t *params,
                  size_t plen)
{
    buf[0] = opcode;
    buf[1] = opcode >> 8;
    buf[2] = plen;
    memcpy(buf + 3, params, plen);
    return 3 + plen;
}

static size_t addr_cmd(uint8_t *buf, uint8_t handle, uint8_t c0, uint8_t c1,
                       uint8_t c2, uint8_t c3, uint8_t c4, uint8_t c5)
{
    uint8_t params[7] = { handle, c0, c1, c2, c3, c4, c5 };

    return cmd(buf, MTK_ADV_SET_RAND_ADDR, params, sizeof(params));
}

/* a set's parameters as the 26 guest sends them: 25 parameters, the handle,
 * the two intervals, the filter policy, the Own_Address_Type at parameter
 * 10, and the channels. The bytes are a capture's. */
static size_t params_cmd(uint8_t *buf, uint8_t handle, uint8_t own_type)
{
    uint8_t params[25] = { handle, 0x13, 0x00, 0xb0, 0x01, 0x00, 0xb0, 0x01,
                           0x00, 0x07, own_type, 0, 0, 0, 0, 0, 0, 0, 0,
                           0x7f, 0x01, 0x00, 0x02, 0, 0 };

    return cmd(buf, MTK_ADV_SET_PARAMS, params, sizeof(params));
}

/* an enable: Enable, NumberOfSets, then each set's Handle, Duration and
 * Max_Extended_Events; the capture's one-set enable is 39 20 06 01 01 00
 * 00 00 00 */
static size_t enable_cmd(uint8_t *buf, uint8_t enable, const uint8_t *sets,
                         size_t n)
{
    uint8_t params[2 + 4 * MTK_ADV_MAX_SETS];
    size_t at = 0;
    size_t i;

    params[at++] = enable;
    params[at++] = n;
    for (i = 0; i < n; i++) {
        params[at++] = sets[i];
        params[at++] = 0;
        params[at++] = 0;
        params[at++] = 0;
    }
    return cmd(buf, MTK_ADV_SET_ENABLE, params, at);
}

static size_t remove_cmd(uint8_t *buf, uint8_t handle)
{
    return cmd(buf, MTK_ADV_REMOVE_SET, &handle, 1);
}

static size_t cmd_only(uint8_t *buf, uint16_t opcode)
{
    return cmd(buf, opcode, NULL, 0);
}

/* a completion the host sends: Command Status, code, length 4, status,
 * opcode and a packet count; or Command Complete, code, length 4, a packet
 * count, the opcode, and the status */
static size_t completion(uint8_t *buf, uint8_t code, uint16_t opcode,
                         uint8_t status)
{
    buf[0] = code;
    buf[1] = 4;
    buf[3] = opcode;
    buf[4] = opcode >> 8;
    if (code == 0x0f) {
        buf[2] = status;
        buf[5] = 0;
        return 6;
    }
    buf[2] = 0;
    buf[5] = status;
    return 6;
}

/* the guest's rotation as macOS's driver does it: the address first, which
 * the firmware refuses, then the parameters, then the enable */
static void rotate(MtkAdvState *s, uint8_t handle, uint8_t own_type,
                   uint8_t seed)
{
    uint8_t cmd_buf[32];
    size_t len;

    len = addr_cmd(cmd_buf, handle, 0x6b, 0x78, 0xd0, 0x64, 0x50, seed);
    mtk_adv_note_command(s, cmd_buf, len);
    len = params_cmd(cmd_buf, handle, own_type);
    mtk_adv_note_command(s, cmd_buf, len);
}

/* what the device does with an enable of these sets: what it would put on
 * the wire before the enable */
static size_t enable(MtkAdvState *s, const uint8_t *sets, size_t nsets,
                     MtkAdvReplay out[], size_t max)
{
    uint8_t cmd_buf[32];
    size_t len = enable_cmd(cmd_buf, 1, sets, nsets);

    mtk_adv_note_command(s, cmd_buf, len);
    return mtk_adv_replay_for(s, cmd_buf, len, out, max);
}

/* the replay is the guest's own command, bytes and all, spent by the send
 * that took it, whose completion the guest must not see */
static void test_rotation_replayed(void)
{
    MtkAdvState s = { };
    MtkAdvReplay replay[MTK_ADV_MAX_SETS];
    uint8_t want[10], evt_buf[8];
    size_t len, n;

    rotate(&s, 0, MTK_ADV_ADDR_RANDOM, 0xa5);
    addr_cmd(want, 0, 0x6b, 0x78, 0xd0, 0x64, 0x50, 0xa5);

    n = enable(&s, (const uint8_t []){ 0 }, 1, replay, ARRAY_SIZE(replay));
    g_assert_cmpuint(n, ==, 1);
    g_assert_cmpuint(replay[0].handle, ==, 0);
    g_assert_cmpuint(replay[0].len, ==, sizeof(want));
    g_assert_cmpmem(replay[0].cmd, replay[0].len, want, sizeof(want));

    g_assert_true(mtk_adv_inject_sent(&s, &replay[0]));
    /* the host's completion of the replay is the device's to swallow */
    len = completion(evt_buf, 0x0f, MTK_ADV_SET_RAND_ADDR, 0x00);
    g_assert_true(mtk_adv_consume_event(&s, evt_buf, len));
    /* and the enable's own completion is the guest's to keep */
    len = completion(evt_buf, 0x0f, MTK_ADV_SET_ENABLE, 0x00);
    g_assert_false(mtk_adv_consume_event(&s, evt_buf, len));

    /* the address is on the controller now: enabling again replays nothing */
    n = enable(&s, (const uint8_t []){ 0 }, 1, replay, ARRAY_SIZE(replay));
    g_assert_cmpuint(n, ==, 0);
}

/* asking what to replay changes nothing: only the send spends the set's
 * address */
static void test_replay_for_is_pure(void)
{
    MtkAdvState s = { };
    MtkAdvReplay replay[MTK_ADV_MAX_SETS];
    uint8_t cmd_buf[32];
    size_t len;

    rotate(&s, 0, MTK_ADV_ADDR_RANDOM, 0x5a);
    len = enable_cmd(cmd_buf, 1, (const uint8_t []){ 0 }, 1);
    g_assert_cmpuint(mtk_adv_replay_for(&s, cmd_buf, len, replay,
                                        ARRAY_SIZE(replay)), ==, 1);
    g_assert_cmpuint(mtk_adv_replay_for(&s, cmd_buf, len, replay,
                                        ARRAY_SIZE(replay)), ==, 1);
}

/* an address sent after the parameters the controller accepted it with
 * needs no replay */
static void test_addr_after_params_not_replayed(void)
{
    MtkAdvState s = { };
    MtkAdvReplay replay[MTK_ADV_MAX_SETS];
    uint8_t cmd_buf[32];
    size_t len;

    len = params_cmd(cmd_buf, 3, MTK_ADV_ADDR_RPA);
    mtk_adv_note_command(&s, cmd_buf, len);
    len = addr_cmd(cmd_buf, 3, 1, 2, 3, 4, 5, 6);
    mtk_adv_note_command(&s, cmd_buf, len);

    g_assert_cmpuint(enable(&s, (const uint8_t []){ 3 }, 1, replay,
                         ARRAY_SIZE(replay)), ==, 0);
}

/* rotation keeps the newest address, not the first */
static void test_latest_addr_kept(void)
{
    MtkAdvState s = { };
    MtkAdvReplay replay[MTK_ADV_MAX_SETS];
    uint8_t want[10], cmd_buf[32];
    size_t len;

    len = addr_cmd(cmd_buf, 0, 1, 1, 1, 1, 1, 1);
    mtk_adv_note_command(&s, cmd_buf, len);
    len = addr_cmd(cmd_buf, 0, 2, 2, 2, 2, 2, 2);
    mtk_adv_note_command(&s, cmd_buf, len);
    len = params_cmd(cmd_buf, 0, MTK_ADV_ADDR_RANDOM);
    mtk_adv_note_command(&s, cmd_buf, len);
    addr_cmd(want, 0, 2, 2, 2, 2, 2, 2);

    g_assert_cmpuint(enable(&s, (const uint8_t []){ 0 }, 1, replay,
                           ARRAY_SIZE(replay)), ==, 1);
    g_assert_cmpmem(replay[0].cmd, replay[0].len, want, sizeof(want));
}

/* a set whose Own_Address_Type is public or static keeps no rotating
 * address; a resolvable one does */
static void test_own_addr_type(void)
{
    MtkAdvState s = { };
    MtkAdvReplay replay[MTK_ADV_MAX_SETS];
    const uint8_t types[] = { 0, 2, MTK_ADV_ADDR_RANDOM, MTK_ADV_ADDR_RPA };
    uint8_t cmd_buf[32];
    size_t len, i;

    for (i = 0; i < 4; i++) {
        len = addr_cmd(cmd_buf, i, 0x6b, 0x78, 0xd0, 0x64, 0x50, i);
        mtk_adv_note_command(&s, cmd_buf, len);
        len = params_cmd(cmd_buf, i, types[i]);
        mtk_adv_note_command(&s, cmd_buf, len);
    }
    /* only the two random ones miss an address their controller should
     * still be waiting for */
    g_assert_cmpuint(enable(&s, (const uint8_t []){ 0, 1 }, 2, replay,
                       ARRAY_SIZE(replay)), ==, 0);
    g_assert_cmpuint(enable(&s, (const uint8_t []){ 2, 3 }, 2, replay,
                       ARRAY_SIZE(replay)), ==, 2);
}

/* an enable that enables nothing replays nothing, and the set still misses
 * its address when a later enable does enable it */
static void test_disable_not_replayed(void)
{
    MtkAdvState s = { };
    MtkAdvReplay replay[MTK_ADV_MAX_SETS];
    uint8_t cmd_buf[32];
    size_t len;

    rotate(&s, 0, MTK_ADV_ADDR_RANDOM, 0xaa);
    len = enable_cmd(cmd_buf, 0, (const uint8_t []){ 0 }, 1);
    mtk_adv_note_command(&s, cmd_buf, len);
    g_assert_cmpuint(mtk_adv_replay_for(&s, cmd_buf, len, replay,
                                        ARRAY_SIZE(replay)), ==, 0);

    /* the capture's other disable: Enable 0 and no sets at all */
    len = cmd(cmd_buf, MTK_ADV_SET_ENABLE, (const uint8_t []){ 0, 0 }, 2);
    mtk_adv_note_command(&s, cmd_buf, len);
    g_assert_cmpuint(mtk_adv_replay_for(&s, cmd_buf, len, replay,
                                        ARRAY_SIZE(replay)), ==, 0);

    g_assert_cmpuint(enable(&s, (const uint8_t []){ 0 }, 1, replay,
                           ARRAY_SIZE(replay)), ==, 1);
}

/* several sets, each its own replay, in the enable's own order */
static void test_multi_set(void)
{
    MtkAdvState s = { };
    MtkAdvReplay replay[MTK_ADV_MAX_SETS];
    size_t n;

    rotate(&s, 5, MTK_ADV_ADDR_RANDOM, 0x55);
    rotate(&s, 1, MTK_ADV_ADDR_RPA, 0x11);
    rotate(&s, 3, 0, 0x33);

    n = enable(&s, (const uint8_t []){ 5, 3, 1 }, 3, replay,
               ARRAY_SIZE(replay));
    g_assert_cmpuint(n, ==, 2);
    g_assert_cmpuint(replay[0].handle, ==, 5);
    g_assert_cmpuint(replay[1].handle, ==, 1);
}

/* a set the guest took away misses nothing: its address went with it */
static void test_remove_clears(void)
{
    MtkAdvState s = { };
    MtkAdvReplay replay[MTK_ADV_MAX_SETS];
    uint8_t cmd_buf[32];
    size_t len, n;

    rotate(&s, 0, MTK_ADV_ADDR_RANDOM, 0x0a);
    rotate(&s, 1, MTK_ADV_ADDR_RANDOM, 0x1a);
    len = remove_cmd(cmd_buf, 0);
    mtk_adv_note_command(&s, cmd_buf, len);

    n = enable(&s, (const uint8_t []){ 0, 1 }, 2, replay,
               ARRAY_SIZE(replay));
    g_assert_cmpuint(n, ==, 1);
    g_assert_cmpuint(replay[0].handle, ==, 1);

    /* clearing every set takes every address away */
    rotate(&s, 0, MTK_ADV_ADDR_RANDOM, 0x0b);
    len = cmd_only(cmd_buf, MTK_ADV_CLEAR_SETS);
    mtk_adv_note_command(&s, cmd_buf, len);
    g_assert_cmpuint(enable(&s, (const uint8_t []){ 0, 1 }, 2, replay,
                           ARRAY_SIZE(replay)), ==, 0);
}

/* HCI Reset ends the sets: enabling on them afterwards has no parameters
 * to wait on, and no address to replay */
static void test_hci_reset(void)
{
    MtkAdvState s = { };
    MtkAdvReplay replay[MTK_ADV_MAX_SETS];
    uint8_t cmd_buf[32];
    size_t len;

    rotate(&s, 0, MTK_ADV_ADDR_RANDOM, 0x0a);
    len = cmd_only(cmd_buf, MTK_ADV_HCI_RESET);
    mtk_adv_note_command(&s, cmd_buf, len);
    g_assert_cmpuint(enable(&s, (const uint8_t []){ 0 }, 1, replay,
                           ARRAY_SIZE(replay)), ==, 0);
}

/* commands beyond the eight sets, and every watched opcode one byte short,
 * change nothing */
static void test_bounds_and_ragged(void)
{
    MtkAdvState s = { };
    MtkAdvReplay replay[MTK_ADV_MAX_SETS];
    uint8_t cmd_buf[32];
    size_t len, i, n;

    rotate(&s, 0, MTK_ADV_ADDR_RANDOM, 0x0a);

    /* a remove of a set that does not exist, and an address for it, leave
     * the real sets alone */
    len = remove_cmd(cmd_buf, 8);
    mtk_adv_note_command(&s, cmd_buf, len);
    len = addr_cmd(cmd_buf, 8, 1, 2, 3, 4, 5, 6);
    mtk_adv_note_command(&s, cmd_buf, len);
    n = enable(&s, (const uint8_t []){ 0 }, 1, replay, ARRAY_SIZE(replay));
    g_assert_cmpuint(n, ==, 1);

    /* the three watched parameter commands, one byte short each time,
     * cache nothing */
    mtk_adv_reset(&s);
    for (i = 0; i < 40; i++) {
        uint8_t junk[40];

        memset(junk, 0xa5, sizeof(junk));
        junk[0] = MTK_ADV_SET_PARAMS & 0xff;
        junk[1] = MTK_ADV_SET_PARAMS >> 8;
        junk[2] = i;
        mtk_adv_note_command(&s, junk, i);
        junk[0] = MTK_ADV_SET_RAND_ADDR & 0xff;
        mtk_adv_note_command(&s, junk, i);
        junk[0] = MTK_ADV_REMOVE_SET & 0xff;
        mtk_adv_note_command(&s, junk, i);
    }
    g_assert_cmpuint(enable(&s, (const uint8_t []){ 0 }, 1, replay,
                           ARRAY_SIZE(replay)), ==, 0);

    /* an enable promising more sets than it carries is not an enable */
    rotate(&s, 0, MTK_ADV_ADDR_RANDOM, 0x0a);
    len = enable_cmd(cmd_buf, 1, (const uint8_t []){ 0 }, 1);
    cmd_buf[4] = 2; /* two sets, one set's bytes */
    mtk_adv_note_command(&s, cmd_buf, len);
    g_assert_cmpuint(mtk_adv_replay_for(&s, cmd_buf, len, replay,
                                        ARRAY_SIZE(replay)), ==, 0);
}

/* completions pass unless they complete the command awaited longest, and a
 * send with no room to await a completion spends nothing */
static void test_completions(void)
{
    MtkAdvState s = { };
    MtkAdvReplay replay[MTK_ADV_MAX_SETS];
    uint8_t evt_buf[8];
    size_t len, i;

    len = completion(evt_buf, 0x0e, MTK_ADV_SET_RAND_ADDR, 0);
    g_assert_false(mtk_adv_consume_event(&s, evt_buf, len));

    rotate(&s, 0, MTK_ADV_ADDR_RANDOM, 0x0a);
    g_assert_cmpuint(enable(&s, (const uint8_t []){ 0 }, 1, replay,
                           ARRAY_SIZE(replay)), ==, 1);
    g_assert_true(mtk_adv_inject_sent(&s, &replay[0]));

    /* the wrong opcode, and another event entirely, pass */
    len = completion(evt_buf, 0x0f, MTK_ADV_SET_ENABLE, 0);
    g_assert_false(mtk_adv_consume_event(&s, evt_buf, len));
    evt_buf[0] = 0x3e;
    g_assert_false(mtk_adv_consume_event(&s, evt_buf, len));
    /* a completion with no room for an opcode is not one */
    len = completion(evt_buf, 0x0e, MTK_ADV_SET_RAND_ADDR, 0);
    g_assert_false(mtk_adv_consume_event(&s, evt_buf, 3));
    /* and it is awaited still: a Command Complete is swallowed too */
    len = completion(evt_buf, 0x0e, MTK_ADV_SET_RAND_ADDR, 0x00);
    g_assert_true(mtk_adv_consume_event(&s, evt_buf, len));

    /* no room left: a send there spends no set */
    rotate(&s, 1, MTK_ADV_ADDR_RANDOM, 0x1a);
    rotate(&s, 2, MTK_ADV_ADDR_RANDOM, 0x2a);
    g_assert_cmpuint(enable(&s, (const uint8_t []){ 1, 2 }, 2, replay,
                         ARRAY_SIZE(replay)), ==, 2);
    /* the room goes to set 1's command, filled with repeats of its
     * opcode: this test only needs the awaiting full */
    g_assert_true(mtk_adv_inject_sent(&s, &replay[0]));
    for (i = 1; i < MTK_ADV_MAX_INJECTED; i++) {
        g_assert_true(mtk_adv_inject_sent(&s, &replay[0]));
    }
    /* set 2's command does not fit, and is not spent */
    g_assert_false(mtk_adv_inject_sent(&s, &replay[1]));

    len = completion(evt_buf, 0x0f, MTK_ADV_SET_RAND_ADDR, 0);
    for (i = 0; i < MTK_ADV_MAX_INJECTED; i++) {
        g_assert_true(mtk_adv_consume_event(&s, evt_buf, len));
    }
    g_assert_cmpuint(enable(&s, (const uint8_t []){ 2 }, 1, replay,
                           ARRAY_SIZE(replay)), ==, 1);
    g_assert_true(mtk_adv_inject_sent(&s, &replay[0]));
    g_assert_cmpuint(enable(&s, (const uint8_t []){ 2 }, 1, replay,
                           ARRAY_SIZE(replay)), ==, 0);
}

/* the exact frames a macOS 26 guest sent to an MT7921 on 2026-12-23, from
 * its usbmon capture: the refused address, then the parameters with the
 * Own_Address_Type at parameter 10, then the 9-byte enable the guest loops
 * on. The enable of that set takes the address command back. */
static void test_measured_frames(void)
{
    static const uint8_t measured_params[] = {
        0x36, 0x20, 0x19, 0x03, 0x10, 0x00, 0x80, 0x0c, 0x00, 0x80, 0x0c,
        0x00, 0x07, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x7f, 0x01, 0x00, 0x02, 0x03, 0x00
    };
    static const uint8_t measured_addr[] = {
        0x35, 0x20, 0x07, 0x03, 0x16, 0xe7, 0x06, 0xbb, 0x48, 0xe7
    };
    static const uint8_t measured_enable[] = {
        0x39, 0x20, 0x06, 0x01, 0x01, 0x03, 0x00, 0x00, 0x00
    };
    MtkAdvState s = { };
    MtkAdvReplay replay[MTK_ADV_MAX_SETS];
    size_t n;

    mtk_adv_note_command(&s, measured_addr, sizeof(measured_addr));
    mtk_adv_note_command(&s, measured_params, sizeof(measured_params));

    n = mtk_adv_replay_for(&s, measured_enable, sizeof(measured_enable),
                           replay, ARRAY_SIZE(replay));
    g_assert_cmpuint(n, ==, 1);
    g_assert_cmpuint(replay[0].handle, ==, 3);
    g_assert_cmpmem(replay[0].cmd, replay[0].len,
                    measured_addr, sizeof(measured_addr));
}

int main(int argc, char **argv)
{
    g_test_init(&argc, &argv, NULL);
    g_test_add_func("/mtk-adv/rotation-replayed", test_rotation_replayed);
    g_test_add_func("/mtk-adv/replay-for-is-pure", test_replay_for_is_pure);
    g_test_add_func("/mtk-adv/addr-after-params-not-replayed",
                    test_addr_after_params_not_replayed);
    g_test_add_func("/mtk-adv/latest-addr-kept", test_latest_addr_kept);
    g_test_add_func("/mtk-adv/own-addr-type", test_own_addr_type);
    g_test_add_func("/mtk-adv/disable-not-replayed",
                    test_disable_not_replayed);
    g_test_add_func("/mtk-adv/multi-set", test_multi_set);
    g_test_add_func("/mtk-adv/remove-clears", test_remove_clears);
    g_test_add_func("/mtk-adv/hci-reset", test_hci_reset);
    g_test_add_func("/mtk-adv/bounds-and-ragged", test_bounds_and_ragged);
    g_test_add_func("/mtk-adv/measured-frames", test_measured_frames);
    g_test_add_func("/mtk-adv/completions", test_completions);
    return g_test_run();
}

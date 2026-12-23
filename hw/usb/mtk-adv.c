/*
 * The LE advertising gate of the MediaTek MT7921's Bluetooth firmware.
 *
 * What it is, and why the guest's AirDrop needs it, is in mtk-adv.h.
 *
 * Copyright (c) 2026
 *
 * This work is licensed under the terms of the GNU GPL, version 2 or later.
 * See the COPYING file in the top-level directory.
 */

#include "qemu/osdep.h"
#include "hw/usb/mtk-adv.h"

/* an HCI command as the class OUT request hands it over: its opcode, then
 * the parameter length, then the parameters */
static uint16_t adv_opcode(const uint8_t *cmd)
{
    return (uint16_t)(cmd[0] | cmd[1] << 8);
}

/* the event's Command Complete and Command Status: Command Complete keeps
 * a packet count before the opcode, Command Status keeps its status there.
 * Either way the opcode of the command completed is the event's fourth
 * byte */
static uint16_t completion_opcode(const uint8_t *evt)
{
    return (uint16_t)(evt[3] | evt[4] << 8);
}

void mtk_adv_reset(MtkAdvState *s)
{
    memset(s->sets, 0, sizeof(s->sets));
}

void mtk_adv_note_command(MtkAdvState *s, const uint8_t *cmd, size_t len)
{
    MtkAdvSet *set;

    if (len < 3) {
        return;
    }
    switch (adv_opcode(cmd)) {
    case MTK_ADV_HCI_RESET:
    case MTK_ADV_CLEAR_SETS:
        if (len == 3) {
            mtk_adv_reset(s);
        }
        return;
    case MTK_ADV_REMOVE_SET:
        if (len != 4) {
            return;
        }
        if (cmd[3] == 0xff) {
            memset(s->sets, 0, sizeof(s->sets));
        } else if (cmd[3] < MTK_ADV_MAX_SETS) {
            memset(&s->sets[cmd[3]], 0, sizeof(s->sets[0]));
        }
        return;
    case MTK_ADV_SET_RAND_ADDR:
        if (len != sizeof(set->addr_cmd) || cmd[3] >= MTK_ADV_MAX_SETS) {
            return;
        }
        set = &s->sets[cmd[3]];
        memcpy(set->addr_cmd, cmd, len);
        /* the controller takes the address only once the set's parameters
         * are on it, which is when the guest's own command succeeded:
         * before them it answered 0x42 and the address is still missing */
        set->addr_pending = !set->params_set;
        return;
    case MTK_ADV_SET_PARAMS:
        /* the capture's frames carry the extended form's 25 parameters:
         * the handle, the intervals, the filter policy, the
         * Own_Address_Type at parameter 10, and the rest */
        if (len != 28 || cmd[3] >= MTK_ADV_MAX_SETS) {
            return;
        }
        set = &s->sets[cmd[3]];
        set->params_set = true;
        set->own_addr_type = cmd[13];
        return;
    default:
        return;
    }
}

/* an enable's sets: Enable, NumberOfSets, then each set's Handle,
 * Duration (2) and Max_Extended_Events (1). The capture's one-set enable
 * that the guest loops on is 9 bytes: 39 20 06 01 01 00 00 00 00. */
static bool adv_enable(const uint8_t *cmd, size_t len)
{
    return len >= 5 && adv_opcode(cmd) == MTK_ADV_SET_ENABLE &&
           cmd[3] == 1 && cmd[4] >= 1 && cmd[4] <= MTK_ADV_MAX_SETS &&
           len == 5 + 4 * (size_t)cmd[4];
}

size_t mtk_adv_replay_for(const MtkAdvState *s, const uint8_t *cmd,
                          size_t len, MtkAdvReplay out[], size_t max)
{
    const MtkAdvSet *set;
    size_t n = 0;
    unsigned i, handle;

    if (!adv_enable(cmd, len)) {
        return 0;
    }
    for (i = 0; i < cmd[4] && n < max; i++) {
        handle = cmd[5 + 4 * i];
        if (handle >= MTK_ADV_MAX_SETS) {
            continue;
        }
        set = &s->sets[handle];
        if (!set->params_set || !set->addr_pending ||
            (set->own_addr_type != MTK_ADV_ADDR_RANDOM &&
             set->own_addr_type != MTK_ADV_ADDR_RPA)) {
            continue;
        }
        out[n].cmd = set->addr_cmd;
        out[n].len = sizeof(set->addr_cmd);
        out[n].handle = handle;
        n++;
    }
    return n;
}

bool mtk_adv_inject_sent(MtkAdvState *s, const MtkAdvReplay *replay)
{
    if (s->n_injected >= MTK_ADV_MAX_INJECTED ||
        replay->handle >= MTK_ADV_MAX_SETS) {
        return false;
    }
    s->injected[s->n_injected++] = adv_opcode(replay->cmd);
    s->sets[replay->handle].addr_pending = false;
    return true;
}

bool mtk_adv_consume_event(MtkAdvState *s, const uint8_t *evt, size_t len)
{
    if (s->n_injected == 0 || len < 5 ||
        (evt[0] != 0x0e && evt[0] != 0x0f)) {
        return false;
    }
    /* the host answers commands in order, so only the completion awaited
     * longest can be one of ours: a command the guest sent itself keeps its
     * own completion whatever it completes */
    if (completion_opcode(evt) != s->injected[0]) {
        return false;
    }
    s->n_injected--;
    memmove(s->injected, s->injected + 1,
            s->n_injected * sizeof(s->injected[0]));
    return true;
}

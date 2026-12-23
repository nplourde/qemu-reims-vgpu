/*
 * The LE advertising gate of the MediaTek MT7921's Bluetooth firmware.
 *
 * The firmware refuses a set's random address (LE Set Advertising Set
 * Random Address, 0x2035) while that set's parameters (0x2036) are not on
 * the controller yet, answering 0x42. macOS's MT7921 driver rotates the
 * address before it sets the parameters, so the address is refused and the
 * enable (0x2039) that follows answers 0x12 again and again; AirDrop's
 * advertisement never starts. The driver is Apple's and stays as it is, so
 * a set whose address the controller never took gets that address, the
 * guest's own command and its own address, back on the wire just before
 * the enable that needs it. The completion of a command this puts on the
 * wire is the guest's to never see: the guest sees one completion per
 * command it sent itself, and no other.
 *
 * Copyright (c) 2026
 *
 * This work is licensed under the terms of the GNU GPL, version 2 or later.
 * See the COPYING file in the top-level directory.
 */

#ifndef HW_USB_MTK_ADV_H
#define HW_USB_MTK_ADV_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* the commands this watches, and HCI Reset, which ends every set.
 * The capture of a macOS 26 guest driving an MT7921 shows 0x203a with no
 * parameters, which is the form that names no set and so ends them all;
 * 0x203b, which that guest never sent, removes one set, named by its
 * handle. */
#define MTK_ADV_HCI_RESET       0x0c03
#define MTK_ADV_SET_RAND_ADDR   0x2035
#define MTK_ADV_SET_PARAMS      0x2036
#define MTK_ADV_SET_ENABLE      0x2039
#define MTK_ADV_CLEAR_SETS      0x203a
#define MTK_ADV_REMOVE_SET      0x203b

/* the Own_Address_Types whose sets carry a rotating address */
#define MTK_ADV_ADDR_RANDOM     1
#define MTK_ADV_ADDR_RPA        3

#define MTK_ADV_MAX_SETS        8
/* completions this can hold waiting: at most one per set of one enable */
#define MTK_ADV_MAX_INJECTED    MTK_ADV_MAX_SETS

typedef struct MtkAdvSet {
    /* the set's parameters are on the controller */
    bool params_set;
    /* the parameters' Own_Address_Type */
    uint8_t own_addr_type;
    /* the guest's whole address command, and whether the controller has
     * taken it yet: it has not when the guest sent it before the set's
     * parameters, which is the order macOS's driver uses */
    bool addr_pending;
    uint8_t addr_cmd[10];
} MtkAdvSet;

typedef struct MtkAdvState {
    MtkAdvSet sets[MTK_ADV_MAX_SETS];
    /* the opcodes this put on the wire, whose completion is not seen yet,
     * oldest first: the host answers commands in order */
    uint16_t injected[MTK_ADV_MAX_INJECTED];
    size_t n_injected;
} MtkAdvState;

/* one command to put on the wire before the guest's; its bytes live in the
 * state, which outlives them here, and the set it belongs to */
typedef struct MtkAdvReplay {
    const uint8_t *cmd;
    size_t len;
    unsigned handle;
} MtkAdvReplay;

/* the controller's sets are gone, as after a reset: what was awaited of
 * commands already on the wire is awaited still */
void mtk_adv_reset(MtkAdvState *s);
/* what the guest sent, before it goes to the host */
void mtk_adv_note_command(MtkAdvState *s, const uint8_t *cmd, size_t len);
/* what to send before cmd, which is a command already noted: the reply is
 * the commands, if any, cmd's sets still miss */
size_t mtk_adv_replay_for(const MtkAdvState *s, const uint8_t *cmd,
                          size_t len, MtkAdvReplay out[], size_t max);
/* one of those commands is on the wire: its set's address is no longer
 * missing, and its completion must be kept from the guest; false if there
 * is no room to await the completion, and nothing is spent */
bool mtk_adv_inject_sent(MtkAdvState *s, const MtkAdvReplay *replay);
/* an event from the host: true if it completes an injected command and the
 * guest must not see it */
bool mtk_adv_consume_event(MtkAdvState *s, const uint8_t *evt, size_t len);

#endif /* HW_USB_MTK_ADV_H */

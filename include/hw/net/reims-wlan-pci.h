/*
 * reims-wlan-pci: a Wi-Fi card whose radio is the host's, paravirtual.
 *
 * The guest ABI lives here: the guest driver (the Airport fork's MtkPvRadio
 * HAL) and the device read the same numbers. Versions: the layout is at
 * REIMS_WLAN_PCI_VERSION 1; the device's register at that offset says what
 * the running device actually is.
 *
 * This library is free software; you can redistribute it and/or modify it
 * under the terms of the GNU Lesser General Public License as published by
 * the Free Software Foundation; either version 2.1 of the License, or (at
 * your option) any later version.
 */

#ifndef HW_NET_REIMS_WLAN_PCI_H
#define HW_NET_REIMS_WLAN_PCI_H

#include "hw/pci/pci_device.h"
#include "hw/net/reims-wlan-ap.h"
#include "qemu/timer.h"
#include "net/net.h"
#include "net/reims-wlan-wire.h"

#define TYPE_REIMS_WLAN_PCI "reims-wlan-pci"
OBJECT_DECLARE_SIMPLE_TYPE(ReimsWlanPCIState, REIMS_WLAN_PCI)

/*
 * PCI identity: the same placeholder vendor as the graphics device (the
 * QEMU vendor, 1234), a device ID reading "WL", and class 0x0280, other
 * network controller. macOS's Airport fork matches on vendor and device.
 */
#define REIMS_WLAN_PCI_VENDOR_ID 0x1234
#define REIMS_WLAN_PCI_DEVICE_ID 0x574c
#define REIMS_WLAN_PCI_REVISION  1

/* The whole guest interface is BAR 0: 4 KiB of registers, no IO ports. */
#define REIMS_WLAN_PCI_REGS_SIZE 0x1000

/*
 * Registers, all little-endian, at byte offsets in BAR 0. Reads of reserved
 * offsets answer 0; writes to them are dropped. A field written by the guest
 * is W, by the device D; RW is both.
 *
 * The radio is the host's, reached over the SEQPACKET socket of the helper
 * (net/reims-wlan-wire.h); everything a guest could ask that is not a frame
 * is a register, so the driver needs no control messages: MACs, the channel
 * and the counters are the interface, and the rings stay pure frame pipes.
 */
#define REIMS_WLAN_REG_ID             0x000 /* D "RWLP" */
#define REIMS_WLAN_REG_VERSION        0x004 /* D */
#define REIMS_WLAN_REG_RADIO          0x008 /* D 0 down, 1 up (Hello seen) */
#define REIMS_WLAN_REG_CHANNEL        0x00c /* D the channel the radio is on */
#define REIMS_WLAN_REG_INT_STATUS     0x010 /* RW write a 1 to clear */
#define REIMS_WLAN_REG_INT_ENABLE     0x014 /* RW the same bits interrupt */
#define REIMS_WLAN_REG_CONTROL        0x018 /* W bit0 ENABLE, see below */
#define REIMS_WLAN_REG_STAT_RX        0x020 /* D frames delivered, u32 */
#define REIMS_WLAN_REG_STAT_TX        0x024 /* D frames the radio took, u32 */
#define REIMS_WLAN_REG_STAT_DROP      0x028 /* D dropped both ways, u32 */
#define REIMS_WLAN_REG_MAC_LO         0x030 /* W MAC low half */
#define REIMS_WLAN_REG_MAC_HI         0x034 /* W MAC high 16 bits */
#define REIMS_WLAN_REG_MAC_KICK       0x038 /* W any write sends SetMac now */
#define REIMS_WLAN_REG_CHANNEL_REQ    0x03c /* W SetChannel: 1 to 233, any
                                             * band's channel number; other
                                             * values are ignored. The
                                             * helper's regulatory list is
                                             * the gate past that */
/* Optional identity extension. CAPS is zero with an old helper. KICK's
 * value is a guest request token; RESULT_SEQ matches it on completion.
 * STATUS: 0 idle, 1 pending, 2 success, 3 invalid, 4 failed, 5 unavailable.
 * No firmware command bytes, slot numbers or resources come from the guest. */
#define REIMS_WLAN_REG_CAPS           0x040
#define REIMS_WLAN_REG_AWDL_LO        0x044
#define REIMS_WLAN_REG_AWDL_HI        0x048
#define REIMS_WLAN_REG_AWDL_ENABLE    0x04c
#define REIMS_WLAN_REG_AWDL_KICK      0x050
#define REIMS_WLAN_REG_AWDL_SEQ       0x054
#define REIMS_WLAN_REG_AWDL_STATUS    0x058

/*
 * The rings. Each is a circular array of REIMS_WLAN_DESC_SIZE-byte
 * descriptors that the guest allocates and the device walks with free-
 * running u32 indices: the device only ever writes PRODUCER of a ring it
 * produces and CONSUMER of a ring it consumes, and a guest reads the other.
 * A ring is empty when the indices are equal and full when producer -
 * consumer equals COUNT; COUNT is a number of descriptors, a power of two.
 * An interrupt bit (below) is raised whenever the device advanced a producer
 * or consumed anything, gated by INT_ENABLE and CONTROL's ENABLE.
 *
 * The device only touches a ring while CONTROL's ENABLE bit is set; with it
 * clear the radio link stays up and counts, and frames go to STAT_DROP.
 */
#define REIMS_WLAN_REG_RX_BASE        0x060 /* RW u64 */
#define REIMS_WLAN_REG_RX_COUNT       0x068 /* RW u32 descriptors */
#define REIMS_WLAN_REG_RX_PRODUCER    0x06c /* D */
#define REIMS_WLAN_REG_RX_CONSUMER    0x070 /* RW */
#define REIMS_WLAN_REG_TX_BASE        0x080 /* RW u64 */
#define REIMS_WLAN_REG_TX_COUNT       0x088 /* RW u32 descriptors */
#define REIMS_WLAN_REG_TX_CONSUMER    0x08c /* D */
#define REIMS_WLAN_REG_TX_PRODUCER    0x090 /* RW */
#define REIMS_WLAN_REG_TX_KICK        0x094 /* W any write asks for a drain */

/* INT_STATUS and INT_ENABLE bits. */
#define REIMS_WLAN_INT_RX             0x1 /* a frame or frames arrived */
#define REIMS_WLAN_INT_TX             0x2 /* the device drained TX */
#define REIMS_WLAN_INT_RADIO          0x4 /* REG_RADIO changed */

/* CONTROL bits. */
#define REIMS_WLAN_CTRL_ENABLE        0x1

/*
 * A descriptor, little-endian. The RX ring's LEN is the buffer's capacity
 * when the guest offers a slot and the frame's length when the device has
 * filled it; the TX ring's is the frame's length, offered. FLAGS is
 * reserved, zero, until descriptors need to say more than their index.
 */
#define REIMS_WLAN_DESC_SIZE          16
typedef struct ReimsWlanDesc {
    uint32_t len;
    uint32_t flags;
    uint64_t addr;
} ReimsWlanDesc;

/*
 * How long between the radio link going down and the next connect attempt,
 * while QEMU runs: the helper outlives a VM restart, and a helper restart
 * costs a VM a second of deafness, not a reboot.
 */
#define REIMS_WLAN_PCI_RECONNECT_MS 2000

/*
 * The channels a guest may ask for: no band numbers one above 233 (6 GHz's
 * last), and none is 0. And how often the helper is asked to retune, at
 * most: a guest that hops faster gets the last channel it asked for, late.
 */
#define REIMS_WLAN_PCI_CHANNEL_MAX     233
#define REIMS_WLAN_PCI_CHANNEL_GAP_MS  500

/* One ring's guest-side words, as the guest wrote them. */
typedef struct ReimsWlanRing {
    uint64_t base;
    uint32_t count;         /* descriptors, a power of two */
    uint32_t producer;
    uint32_t consumer;
} ReimsWlanRing;

/* The whole radio link and its guest interface. */
struct ReimsWlanPCIState {
    PCIDevice dev;
    MemoryRegion mmio;

    /* The helper's socket, from the radio= property; NULL without one, and
     * then the device is an unclaimed card: RADIO stays down. */
    char *radio_path;
    int radio_fd;           /* -1 when down; SEQPACKET, nonblocking */
    bool radio_hello;       /* the helper's Hello has been read */
    QEMUTimer *reconnect;
    bool connecting;        /* a nonblocking connect waits for writable */

    /* A stopped VM's memory is not written: the socket is not read and the
     * beacon does not fire until it runs again. */
    bool vm_running;
    VMChangeStateEntry *vm_state;

    /* Rings: the guest's words, kept as the guest wrote them. */
    ReimsWlanRing rx, tx;

    uint32_t int_status;
    uint32_t int_enable;
    uint32_t control;

    /* The channel the guest last asked for, what REG_CHANNEL answers; the
     * one the helper was last told, and when (realtime ms); the timer that
     * tells it the newer one once the gap has passed. */
    uint16_t channel;
    uint16_t channel_sent;
    int64_t channel_sent_ms;
    QEMUTimer *channel_timer;

    /* The MAC staged by MAC_LO/HI for the next MAC_KICK. */
    uint8_t mac[6];
    bool mac_valid;
    uint32_t radio_caps, identity_serial, identity_seq[2];
    uint8_t awdl_stage[6], awdl_pending[6], awdl_mac[6];
    uint32_t awdl_enable, awdl_seq, awdl_status;
    bool awdl_pending_enable, awdl_enabled;

    uint32_t stat_rx;
    uint32_t stat_tx;
    uint32_t stat_drop;

    /* The synthetic AP: the BSS the guest joins, its netdev uplink, and
     * the beacon that keeps the join believable. */
    ReimsWlanAP ap;
    NICConf conf;
    NICState *nic;

    /* Isolation knobs for debugging the join, all off unless asked for:
     * x-ap-quiet hears the BSS's frames and answers none, x-ap-silent sends
     * no beacon, x-ap-noassoc stalls the join at authentication, and
     * x-no-bridge-rx drops what the netdev sends the guest. */
    bool ap_quiet;
    bool ap_silent;
    bool ap_noassoc;
    bool no_bridge_rx;

    /* Bounce buffers: frames never larger than REIMS_WLAN_MAX_FRAME cross
     * either boundary, and one receive holds a whole batch. */
    uint8_t rx_msg[65536];
    uint8_t frame[REIMS_WLAN_MAX_FRAME];
};

#endif /* HW_NET_REIMS_WLAN_PCI_H */

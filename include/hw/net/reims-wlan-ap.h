/*
 * reims-wlan-pci's synthetic access point: the BSS the guest joins.
 *
 * The device is an access point named "reims" on the guest's chosen
 * channel: open, no crypto, one associated station (the guest). It exists
 * so macOS sees a normal Wi-Fi connection; its uplink is a netdev, and it
 * is the split point of everything the guest transmits: frames of this BSS
 * end here, everything else - AWDL above all - goes to the host radio.
 *
 * This library is free software; you can redistribute it and/or modify it
 * under the terms of the GNU Lesser General Public License as published by
 * the Free Software Foundation; either version 2.1 of the License, or (at
 * your option) any later version.
 */

#ifndef HW_NET_REIMS_WLAN_AP_H
#define HW_NET_REIMS_WLAN_AP_H

#include "qemu/timer.h"

struct ReimsWlanPCIState;

/* The one BSS, and the beacon that keeps it alive: 100 TU. */
#define REIMS_WLAN_AP_SSID     "reims"
#define REIMS_WLAN_AP_SSID_LEN 5
#define REIMS_WLAN_AP_BEACON_NS (102400 * 1000)

/* Everything an access point remembers. One BSS, one station, so this is
 * small; the guest's MAC is not kept here, it is the device's MAC, the
 * one the guest itself writes to MAC_LO/HI - which also makes the split
 * decision trivially agree with what the helper was told. */
typedef struct ReimsWlanAP {
    bool associated;
    uint16_t seq;           /* the sequence of what the AP transmits */
    uint64_t tspec;         /* the beacons' timestamp, counting up */
    QEMUTimer *beacon;
    uint8_t sta[6];         /* the station as it has introduced itself: its
                             * addr2, which is the only MAC that ever sees
                             * the bridged frames; the guest randomizes its
                             * address across boots, so no config knows it */
    bool sta_valid;
} ReimsWlanAP;

/* A frame the guest transmitted. Returns true when the frame belonged to
 * this BSS and ends here - answered, bridged or dropped - and false when
 * the radio should see it. */
bool reims_wlan_ap_input(struct ReimsWlanPCIState *s,
                         const uint8_t *frame, size_t len);

/* Ethernet from the netdev: wrapped into a frame of the BSS and put on
 * the guest's RX ring. NULL netdev, no association, no room: dropped. */
void reims_wlan_ap_net_init(struct ReimsWlanPCIState *s);
void reims_wlan_ap_net_exit(struct ReimsWlanPCIState *s);

/* The beacon timer: armed at realize, gone at exit. */
void reims_wlan_ap_start(struct ReimsWlanPCIState *s);
void reims_wlan_ap_stop(struct ReimsWlanPCIState *s);

/* The VM stopped or runs again: the beacon pauses with it. */
void reims_wlan_ap_run(struct ReimsWlanPCIState *s, bool running);

/* The guest's RX ring, from the AP's side. In reims-wlan-pci.c. */
void reims_wlan_ap_deliver(struct ReimsWlanPCIState *s,
                           const uint8_t *frame, size_t len);

/* Clears the association; the beacon restarts counting. */
void reims_wlan_ap_reset(struct ReimsWlanPCIState *s);

#endif /* HW_NET_REIMS_WLAN_AP_H */

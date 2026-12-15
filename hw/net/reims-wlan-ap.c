/*
 * reims-wlan-pci's synthetic access point. See reims-wlan-ap.h.
 *
 * The frame formats here are 802.11 as the air carries them, little-endian
 * on the wire: the guest's net80211 stack eats exactly what a card's RX
 * path would hand it, which is the whole trick - no private management
 * protocol between guest and device.
 *
 * This work is licensed under the terms of the GNU GPL, version 2 or later.
 * See the COPYING file in the top-level directory.
 */

#include "qemu/osdep.h"
#include "hw/net/reims-wlan-ap.h"
#include "hw/net/reims-wlan-pci.h"
#include "net/net.h"
#include "trace.h"

/* Frame control, as two bytes. */
#define FC_MGMT(type)       ((type) << 4) /* management, protocol 0 */
#define FC_PROBE_REQ        FC_MGMT(4)
#define FC_PROBE_RESP       FC_MGMT(5)
#define FC_BEACON           FC_MGMT(8)
#define FC_AUTH             FC_MGMT(11)
#define FC_DEAUTH           FC_MGMT(12)
#define FC_ASSOC_REQ        FC_MGMT(0)
#define FC_ASSOC_RESP       FC_MGMT(1)
#define FC_DISASSOC         FC_MGMT(10)
#define FC_DATA             0x08          /* type data, non-QoS */
#define FC_DATA_QOS         0x88          /* ... with a QoS field */
#define FC_TODS             0x01          /* the second byte's flags */
#define FC_FROMDS           0x02
#define FC_ADDR4            0x03

#define HDR_MGMT            24
#define HDR_DATA            24
#define HDR_DATA_QOS        26
#define LLC_LEN             8             /* AA AA 03 + OUI + ethertype */

/* The channel the AP claims when the guest never asked for one. */
#define REIMS_WLAN_AP_DEFAULT_CHANNEL 149

/* Supported rates of 802.11a, which is what an AP on 5 GHz advertises.
 * The values are the spike's, the ones an iPhone joins without fuss. */
static const uint8_t ap_rates[] = { 0x8c, 0x12, 0x98, 0x24, 0xb0, 0x48,
                                    0x60, 0x6c };

/* The BSSID: the guest's own MAC with the locally-administered bit
 * flipped, so the AP and its one station are two distinct addresses and
 * the pair is still a function of one number the guest chose. */
static void ap_bssid(const ReimsWlanPCIState *s, uint8_t out[6])
{
    static const uint8_t zero[6] = { 0 };
    const uint8_t *m = memcmp(s->mac, zero, 6) ? s->mac : s->conf.macaddr.a;

    memcpy(out, m, 6);
    out[0] ^= 0x02;
}

/* The one station: the guest's registered MAC, the same source the BSSID
 * is derived from, so the pair always agrees. */
static void ap_sta(const ReimsWlanPCIState *s, uint8_t out[6])
{
    static const uint8_t zero[6] = { 0 };

    if (s->ap.sta_valid) {
        memcpy(out, s->ap.sta, 6);        /* what its own frames say */
        return;
    }
    memcpy(out, memcmp(s->mac, zero, 6) ? s->mac : s->conf.macaddr.a, 6);
}

/* A frame that introduced its sender. The join itself announces the
 * management address macOS masks per process, but that one is soon
 * corrected by the station's first ToDS data frame, whose addr2 is the
 * address that actually answers to bridged traffic; those frames are
 * already bssid-filtered, so a second station on the radio (AWDL)
 * cannot get the bridge to aim at it. The guest randomizes its address
 * across boots, so this is the only way to know it. */
static void ap_learn(struct ReimsWlanPCIState *s, const uint8_t *frame)
{
    if (frame[10] & 1) {
        return;                           /* a group address is no station */
    }
    if (!s->ap.sta_valid || memcmp(s->ap.sta, frame + 10, 6) != 0) {
        memcpy(s->ap.sta, frame + 10, 6);
        s->ap.sta_valid = true;
    }
}

static bool is_broadcast(const uint8_t *addr)
{
    static const uint8_t bcast[6] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };

    return memcmp(addr, bcast, 6) == 0;
}

/* Is this frame's address our BSS's (ours or the broadcast)? */
static bool for_us(const ReimsWlanPCIState *s, const uint8_t *frame)
{
    uint8_t bssid[6];

    ap_bssid(s, bssid);
    return is_broadcast(frame + 4) || memcmp(frame + 4, bssid, 6) == 0;
}

/*
 * The management header, and the two fixed parts every guest reads.
 */
static size_t mgmt_hdr(uint8_t *out, uint8_t fc, const uint8_t *da,
                       const uint8_t *bssid, uint16_t seq)
{
    out[0] = fc;
    out[1] = 0;
    out[2] = 0;
    out[3] = 0;                           /* duration: not power managed */
    memcpy(out + 4, da, 6);
    memcpy(out + 10, bssid, 6);           /* addr2, addr3: this is the AP */
    memcpy(out + 16, bssid, 6);
    stw_le_p(out + 22, seq << 4);
    return HDR_MGMT;
}

/* Appends one tagged element. */
static void elem_put(uint8_t *out, size_t *n, uint8_t id,
                     const void *data, size_t len)
{
    out[*n] = id;
    out[*n + 1] = len;
    memcpy(out + *n + 2, data, len);
    *n += 2 + len;
}

/* The fixed 12 bytes of a beacon and a probe response. */
static void mgmt_fixed(uint8_t *out, uint64_t tspec)
{
    stq_le_p(out, tspec);
    stw_le_p(out + 8, 100);               /* beacon interval, TU */
    stw_le_p(out + 10, 0x0001);           /* capability: ESS, open */
}

/* Everything the guest's scan needs to like us. TIM only goes in beacons. */
static void ap_elements(const ReimsWlanPCIState *s, uint8_t *out, size_t *n,
                        bool tim)
{
    static const uint8_t tim_body[4] = { 0, 0, 0, 0 };
    uint8_t chan = s->channel ? s->channel
                              : REIMS_WLAN_AP_DEFAULT_CHANNEL;

    *n = 0;
    elem_put(out, n, 0, REIMS_WLAN_AP_SSID, REIMS_WLAN_AP_SSID_LEN);
    elem_put(out, n, 1, ap_rates, sizeof ap_rates);
    elem_put(out, n, 3, &chan, 1);
    if (tim) {
        elem_put(out, n, 5, tim_body, sizeof tim_body);
    }
}

/* An answer, on the BSS, to the guest. */
static void ap_send(struct ReimsWlanPCIState *s, uint8_t fc, const uint8_t *da,
                    const uint8_t *body, size_t blen)
{
    uint8_t buf[512];
    uint8_t bssid[6];
    size_t n;

    ap_bssid(s, bssid);
    n = mgmt_hdr(buf, fc, da, bssid, s->ap.seq++);
    memcpy(buf + n, body, blen);
    reims_wlan_ap_deliver(s, buf, n + blen);
}

/*
 * The frames of the BSS, in and out.
 */
static void ap_probe_resp(struct ReimsWlanPCIState *s, const uint8_t *da)
{
    uint8_t body[128], elems[128];
    size_t en;

    ap_elements(s, elems, &en, false);
    mgmt_fixed(body, s->ap.tspec);
    memcpy(body + 12, elems, en);
    ap_send(s, FC_PROBE_RESP, da, body, 12 + en);
}

static void ap_beacon_frame(struct ReimsWlanPCIState *s)
{
    uint8_t body[128], elems[128], bcast[6];
    size_t en;

    ap_elements(s, elems, &en, true);
    mgmt_fixed(body, s->ap.tspec += 102400); /* one interval later, in µs */
    memcpy(body + 12, elems, en);
    memset(bcast, 0xff, 6);
    ap_send(s, FC_BEACON, bcast, body, 12 + en);
}

static void ap_auth_resp(struct ReimsWlanPCIState *s, const uint8_t *da)
{
    uint8_t body[6] = { 0, 0, 2, 0, 0, 0 }; /* open, transaction 2, OK */

    ap_send(s, FC_AUTH, da, body, sizeof body);
}

static void ap_assoc_resp(struct ReimsWlanPCIState *s, const uint8_t *da)
{
    /*
     * capability, status, AID, then the supported-rates element: the core's
     * assoc-response parser treats a missing rates IE as fatal and never
     * reaches S_RUN, so airportd sits until it aborts the join.
     */
    uint8_t body[6 + 2 + sizeof(ap_rates)];
    size_t n = 0;

    stw_le_p(body, 0x0001);               /* capability: ESS */
    stw_le_p(body + 2, 0);                /* status: success */
    stw_le_p(body + 4, 0x8001);           /* AID 1, associated */
    n = 6;
    body[n++] = 0x01;                     /* Element ID: supported rates */
    body[n++] = sizeof(ap_rates);
    memcpy(body + n, ap_rates, sizeof(ap_rates));
    n += sizeof(ap_rates);
    ap_send(s, FC_ASSOC_RESP, da, body, n);
}

/* Is the SSID element at the frame's body offset ours (or a wildcard)? */
static bool ssid_matches(const uint8_t *frame, size_t len, size_t body,
                         bool wildcard_ok)
{
    size_t off = body;

    while (off + 2 <= len) {
        size_t elen = frame[off + 1];

        if (off + 2 + elen > len) {
            return false;                 /* malformed: not for us */
        }
        if (frame[off] == 0) {
            if (elen == 0) {
                return wildcard_ok;
            }
            return elen == REIMS_WLAN_AP_SSID_LEN &&
                   memcmp(frame + off + 2, REIMS_WLAN_AP_SSID, elen) == 0;
        }
        off += 2 + elen;
    }
    return false;                         /* no SSID element at all */
}

/* A data frame of the BSS on its way to the bridge. */
static void ap_bridge(struct ReimsWlanPCIState *s, const uint8_t *frame,
                      size_t len, size_t body)
{
    uint8_t eth[1518];
    static const uint8_t snap[3] = { 0xaa, 0xaa, 0x03 };
    const uint8_t *da, *sa;
    size_t plen;

    if (len < body + LLC_LEN) {
        s->stat_drop++;
        return;
    }
    if (memcmp(frame + body, snap, sizeof snap) != 0) {
        s->stat_drop++;                   /* not RFC 1042: this bridge does
                                           * only the one encapsulation */
        trace_reims_wlan_ap_not_snap();
        return;
    }
    /* ToDS: addr3 is the final destination, addr2 the guest. */
    da = frame + 16;
    sa = frame + 10;
    plen = len - body - LLC_LEN;
    if (plen > sizeof eth - 14) {
        s->stat_drop++;
        return;
    }
    memcpy(eth, da, 6);
    memcpy(eth + 6, sa, 6);
    memcpy(eth + 12, frame + body + 6, 2); /* the ethertype, from the SNAP */
    memcpy(eth + 14, frame + body + LLC_LEN, plen);
    if (!qemu_get_queue(s->nic)->peer) {
        s->stat_drop++;                   /* the BSS has no uplink */
        return;
    }
    qemu_send_packet(qemu_get_queue(s->nic), eth, 14 + plen);
    trace_reims_wlan_ap_bridge_tx(14 + plen);
}

bool reims_wlan_ap_input(struct ReimsWlanPCIState *s,
                         const uint8_t *frame, size_t len)
{
    uint8_t fc0, fc1;

    if (len < HDR_MGMT) {
        return false;
    }
    if (s->ap_quiet) {
        return true;                      /* isolation: hear, but never answer */
    }
    fc0 = frame[0];
    fc1 = frame[1];

    if ((fc0 & 0x0c) == 0x00) {           /* management */
        switch (fc0 & 0xf0) {
        case FC_PROBE_REQ:
            if (ssid_matches(frame, len, HDR_MGMT + 10, true)) {
                trace_reims_wlan_ap_probe();
                ap_probe_resp(s, frame + 10);
                return true;
            }
            return false;                 /* someone else's SSID: the air */
        case FC_AUTH:
            if (for_us(s, frame)) {
                ap_learn(s, frame);
                trace_reims_wlan_ap_auth();
                ap_auth_resp(s, frame + 10);
                return true;
            }
            return false;
        case FC_ASSOC_REQ:
            if (for_us(s, frame) &&
                ssid_matches(frame, len, HDR_MGMT + 4, false)) {
                if (s->ap_noassoc) {
                    return true;          /* isolation: stall the join at S_AUTH */
                }
                s->ap.associated = true;
                ap_learn(s, frame);
                trace_reims_wlan_ap_assoc();
                ap_assoc_resp(s, frame + 10);
                return true;
            }
            return false;
        case FC_DEAUTH:
        case FC_DISASSOC:
            if (for_us(s, frame)) {
                s->ap.associated = false;
                trace_reims_wlan_ap_disassoc();
                return true;
            }
            return false;
        default:
            /* Action frames above all: AWDL lives in them, and the radio
             * must see every one. */
            return false;
        }
    }

    if ((fc0 & 0x0c) == 0x08 && (fc1 & 0x03) == FC_TODS) { /* data to the AP */
        size_t body = (fc0 & 0x80) ? HDR_DATA_QOS : HDR_DATA;
        uint8_t bssid[6];

        ap_bssid(s, bssid);
        if (memcmp(frame + 4, bssid, 6) != 0) {
            return false;                 /* someone else's BSS: the air */
        }
        if (!s->ap.associated) {
            s->stat_drop++;               /* data before joining: gone */
            return true;
        }
        /* The join's own address is the masked management one; the address
         * that answers to bridged data is the one in these frames, and
         * only our BSS sees this far - AWDL's chatter is filtered by the
         * bssid match above. */
        ap_learn(s, frame);
        ap_bridge(s, frame, len, body);
        return true;
    }

    return false;
}

/*
 * The netdev: Ethernet in, a frame of the BSS out.
 */
static bool reims_wlan_ap_can_receive(NetClientState *nc)
{
    /* Never gate this on the association: a peer that gets 0 back from
     * qemu_send_packet_async() stops reading its source (tap_read_poll(false)
     * in tap_send()), and nothing re-enables a direct NIC<->netdev pair's
     * read handler afterwards. One broadcast that arrives before the guest
     * joins would silence the uplink for the whole run. Frames of a BSS
     * that is not associated are dropped in reims_wlan_ap_receive(). */
    return nc->peer != NULL;
}

static ssize_t reims_wlan_ap_receive(NetClientState *nc, const uint8_t *buf,
                                     size_t size)
{
    struct ReimsWlanPCIState *s = qemu_get_nic_opaque(nc);
    uint8_t frame[1536];
    uint8_t bssid[6], sta[6];
    size_t total;

    if (size < 14 || size > 1518) {
        s->stat_drop++;
        return size;                      /* not Ethernet: drop it */
    }
    if (s->no_bridge_rx) {
        s->stat_drop++;                   /* isolation experiment */
        return size;
    }
    if (!s->ap.associated) {
        s->stat_drop++;
        return size;
    }
    total = HDR_DATA + LLC_LEN + size - 14;
    if (total > sizeof frame) {
        s->stat_drop++;
        return size;
    }

    ap_bssid(s, bssid);
    ap_sta(s, sta);
    frame[0] = FC_DATA;
    frame[1] = FC_FROMDS;
    frame[2] = 0;
    frame[3] = 0;
    memcpy(frame + 4, sta, 6);            /* addr1: the one station */
    memcpy(frame + 10, bssid, 6);         /* addr2: us */
    memcpy(frame + 16, buf + 6, 6);       /* addr3: the source */
    stw_le_p(frame + 22, s->ap.seq++ << 4);
    frame[HDR_DATA] = 0xaa;
    frame[HDR_DATA + 1] = 0xaa;
    frame[HDR_DATA + 2] = 0x03;
    memset(frame + HDR_DATA + 3, 0, 3);   /* the OUI: RFC 1042 */
    memcpy(frame + HDR_DATA + 6, buf + 12, 2);
    memcpy(frame + HDR_DATA + LLC_LEN, buf + 14, size - 14);

    reims_wlan_ap_deliver(s, frame, total);
    trace_reims_wlan_ap_bridge_rx(size);
    return size;
}

static NetClientInfo reims_wlan_ap_net_info = {
    .type = NET_CLIENT_DRIVER_NIC,
    .size = sizeof(NICState),
    .can_receive = reims_wlan_ap_can_receive,
    .receive = reims_wlan_ap_receive,
};

void reims_wlan_ap_net_init(struct ReimsWlanPCIState *s)
{
    DeviceState *d = DEVICE(&s->dev);

    qemu_macaddr_default_if_unset(&s->conf.macaddr);
    s->nic = qemu_new_nic(&reims_wlan_ap_net_info, &s->conf,
                          object_get_typename(OBJECT(&s->dev)), d->id,
                          &d->mem_reentrancy_guard, s);
    qemu_format_nic_info_str(qemu_get_queue(s->nic), s->conf.macaddr.a);
}

void reims_wlan_ap_net_exit(struct ReimsWlanPCIState *s)
{
    if (s->nic) {
        qemu_del_nic(s->nic);
        s->nic = NULL;
    }
}

/*
 * The beacon: the guest's join is only believable if the BSS is alive,
 * and realtime keeps it alive through a guest that has nothing to run.
 * Without an enabled ring there is no one to hear it, so the timer just
 * keeps time: a silent guest should not see a STAT_DROP counter race. A
 * stopped VM hears nothing either, and its memory is not written: the
 * timer lapses, and the VM's next run arms it again.
 */
static void reims_wlan_ap_beacon(void *opaque)
{
    struct ReimsWlanPCIState *s = opaque;

    if (!s->vm_running) {
        return;
    }
    if ((s->control & REIMS_WLAN_CTRL_ENABLE) && s->rx.count &&
        !s->ap_silent) {
        ap_beacon_frame(s);
    }
    timer_mod(s->ap.beacon,
              qemu_clock_get_ns(QEMU_CLOCK_REALTIME) +
              REIMS_WLAN_AP_BEACON_NS);
}

void reims_wlan_ap_start(struct ReimsWlanPCIState *s)
{
    s->ap.beacon = timer_new_ns(QEMU_CLOCK_REALTIME, reims_wlan_ap_beacon, s);
    timer_mod(s->ap.beacon,
              qemu_clock_get_ns(QEMU_CLOCK_REALTIME) +
              REIMS_WLAN_AP_BEACON_NS);
}

void reims_wlan_ap_stop(struct ReimsWlanPCIState *s)
{
    timer_del(s->ap.beacon);
    timer_free(s->ap.beacon);
    s->ap.beacon = NULL;
}

void reims_wlan_ap_run(struct ReimsWlanPCIState *s, bool running)
{
    if (!running) {
        timer_del(s->ap.beacon);
    } else if (!timer_pending(s->ap.beacon)) {
        timer_mod(s->ap.beacon,
                  qemu_clock_get_ns(QEMU_CLOCK_REALTIME) +
                  REIMS_WLAN_AP_BEACON_NS);
    }
}

void reims_wlan_ap_reset(struct ReimsWlanPCIState *s)
{
    s->ap.associated = false;
    s->ap.sta_valid = false;
    s->ap.seq = 0;
    s->ap.tspec = 0;
}

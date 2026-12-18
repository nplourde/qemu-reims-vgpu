/*
 * reims-wlan-pci: a Wi-Fi card whose radio is the host's.
 *
 * The guest sees a small PCI network controller; the antenna is the host's
 * wlan, held by the reims-wifi-radio helper (crates/reims-wifi-radio in the
 * reims-vgpu repository), which owns a monitor interface, keeps the channel
 * and the firmware's MAC knowledge, and speaks the SEQPACKET wire of
 * net/reims-wlan-wire.h. The device itself holds no radio state at all: it
 * is two DMA rings, a register file, one MSI vector and a socket.
 *
 * What the card is for is two things a guest cannot do with an emulated
 * NIC: AWDL, which needs raw 802.11 with the firmware's hardware ACKs (the
 * spikes' S2: only a MAC the firmware knows is ACKed), and a macOS Airport
 * kext driving an open network without a supplicant. Every frame goes and
 * comes as a plain 802.11 frame, radiotap nowhere in sight: the helper adds
 * and strips it, and the guest's channel and MAC choices reach the host as
 * registers, which the device turns into wire messages.
 *
 * The synthetic access point ("reims") answers authentication and
 * association itself; data frames of its BSS leave through the netdev=
 * uplink (ap_bridge) and what arrives from that netdev is wrapped back
 * into the air as FromDS data. reims_wlan_ap_input() is where the split
 * lives: everything else routes to the radio socket both ways.
 *
 * Interrupts are MSI only, one vector: the card offers no INTx, and a guest
 * that has not enabled MSI still sees INT_STATUS but gets no signal.
 *
 * Copyright (c) 2026
 *
 * This work is licensed under the terms of the GNU GPL, version 2 or later.
 * See the COPYING file in the top-level directory.
 */

#include "qemu/osdep.h"
#include <sys/socket.h>
#include <sys/un.h>
#include "qapi/error.h"
#include "qemu/error-report.h"
#include "qemu/main-loop.h"
#include "qemu/module.h"
#include "qemu/sockets.h"
#include "hw/core/qdev-properties.h"
#include "hw/net/reims-wlan-pci.h"
#include "hw/pci/msi.h"
#include "hw/pci/pci_device.h"
#include "migration/vmstate.h"
#include "system/runstate.h"
#include "trace.h"

/* The largest ring the guest may ask for, in descriptors. */
#define REIMS_WLAN_RING_MAX 4096

static const VMStateDescription vmstate_reims_wlan_pci;

static bool reims_wlan_count_valid(uint32_t count)
{
    return count != 0 && (count & (count - 1)) == 0 &&
           count <= REIMS_WLAN_RING_MAX;
}

/* ------------------------------------------------------------------ *
 * Interrupts
 * ------------------------------------------------------------------ */

/* The status bits that signal now: enabled, and with the card enabled. */
static uint32_t reims_wlan_pci_int_armed(ReimsWlanPCIState *s)
{
    if (!(s->control & REIMS_WLAN_CTRL_ENABLE)) {
        return 0;
    }
    return s->int_status & s->int_enable;
}

static void reims_wlan_pci_interrupt(ReimsWlanPCIState *s, uint32_t bits)
{
    s->int_status |= bits;
    if (!(s->control & REIMS_WLAN_CTRL_ENABLE)) {
        return;
    }
    if ((s->int_enable & bits) && msi_enabled(&s->dev)) {
        trace_reims_wlan_pci_interrupt(bits);
        msi_notify(&s->dev, 0);
    }
}

/* ------------------------------------------------------------------ *
 * The radio socket
 * ------------------------------------------------------------------ */

/* Sends one wire message; -1 for a queue the helper is not draining, a
 * dead socket or a closed link, any of which costs a counted drop. */
static ssize_t reims_wlan_pci_radio_send(ReimsWlanPCIState *s,
                                         const uint8_t *msg, size_t len)
{
    ssize_t n;

    if (s->radio_fd < 0) {
        return -1;
    }
    n = send(s->radio_fd, msg, len, MSG_DONTWAIT | MSG_NOSIGNAL);
    return n < 0 ? -1 : n;
}

static void reims_wlan_pci_reconnect_arm(ReimsWlanPCIState *s)
{
    if (s->radio_path && !timer_pending(s->reconnect)) {
        timer_mod(s->reconnect, qemu_clock_get_ms(QEMU_CLOCK_REALTIME) +
                  REIMS_WLAN_PCI_RECONNECT_MS);
    }
}

/* Brings the radio link down, if it was up: the register's change is the
 * event, and the timer will try the helper again. */
static void reims_wlan_pci_radio_down(ReimsWlanPCIState *s)
{
    bool was = s->radio_hello;

    if (s->radio_fd >= 0) {
        qemu_set_fd_handler(s->radio_fd, NULL, NULL, NULL);
        close(s->radio_fd);
        s->radio_fd = -1;
    }
    s->radio_hello = false;
    s->radio_caps = 0;
    s->awdl_status = 5;
    s->connecting = false;
    /* the helper that answers next knows no channel of ours: the guest's
     * next request goes, even the same one */
    s->channel_sent = 0;
    if (was) {
        reims_wlan_pci_interrupt(s, REIMS_WLAN_INT_RADIO);
    }
    reims_wlan_pci_reconnect_arm(s);
}

static void reims_wlan_pci_rx_frame(ReimsWlanPCIState *s,
                                    const uint8_t *frame, size_t len);

/* The AP's way into the guest's RX ring. */
void reims_wlan_ap_deliver(ReimsWlanPCIState *s,
                           const uint8_t *frame, size_t len)
{
    reims_wlan_pci_rx_frame(s, frame, len);
}
static void reims_wlan_pci_tx_drain(ReimsWlanPCIState *s);
static void reims_wlan_pci_send_mac(ReimsWlanPCIState *s);
static void reims_wlan_pci_send_identity(ReimsWlanPCIState *s, int kind,
                                        bool enable, const uint8_t *mac)
{
    uint8_t msg[13] = { REIMS_WLAN_MSG_IDENTITY };
    s->identity_seq[kind] = ++s->identity_serial;
    reims_wlan_wire_put32(msg + 1, s->identity_seq[kind]);
    msg[5] = kind;
    msg[6] = enable;
    if (enable) {
        memcpy(msg + 7, mac, 6);
    }
    if (kind == 1) {
        s->awdl_pending_enable = enable;
        memcpy(s->awdl_pending, msg + 7, 6);
        s->awdl_status = 1;
    }
    if (reims_wlan_pci_radio_send(s, msg, sizeof(msg)) != sizeof(msg)) {
        reims_wlan_pci_radio_down(s);
    }
}

/* One received wire message. */
static void reims_wlan_pci_radio_message(ReimsWlanPCIState *s,
                                         const uint8_t *msg, size_t len)
{
    ReimsWlanBatchIter it;

    switch (msg[0]) {
    case REIMS_WLAN_MSG_HELLO:
        if (len < 2 || msg[1] != REIMS_WLAN_WIRE_VERSION) {
            error_report("reims-wlan-pci: radio helper speaks wire version "
                         "%u, this device %u: refusing the link",
                         len >= 2 ? msg[1] : 0, REIMS_WLAN_WIRE_VERSION);
            reims_wlan_pci_radio_down(s);
            return;
        }
        if (s->radio_hello) {
            return;
        }
        s->radio_hello = true;
        s->radio_caps = len >= 6 ? reims_wlan_wire_get32(msg + 2) &
            REIMS_WLAN_CAP_IDENTITIES : 0;
        if (s->mac_valid) {
            reims_wlan_pci_send_mac(s);
        }
        if (s->radio_caps & REIMS_WLAN_CAP_IDENTITIES) {
            reims_wlan_pci_send_identity(s, 1, s->awdl_enabled, s->awdl_mac);
        }
        s->connecting = false;
        trace_reims_wlan_pci_radio_event(1);
        reims_wlan_pci_interrupt(s, REIMS_WLAN_INT_RADIO);
        return;
    case REIMS_WLAN_MSG_IDENTITY_RESULT: {
        uint32_t sequence, status;
        if (!s->radio_hello || !(s->radio_caps & REIMS_WLAN_CAP_IDENTITIES) ||
            len != 9) {
            return;
        }
        sequence = reims_wlan_wire_get32(msg + 1);
        status = reims_wlan_wire_get32(msg + 5);
        if (sequence == s->identity_seq[0] && status != 0) {
            /* No station means no safe dual-identity service. */
            reims_wlan_pci_radio_down(s);
        } else if (sequence == s->identity_seq[1] && s->awdl_status == 1) {
            s->awdl_status = status == 0 ? 2 : status == 1 ? 3 : 4;
            if (status == 0) {
                s->awdl_enabled = s->awdl_pending_enable;
                memcpy(s->awdl_mac, s->awdl_pending, 6);
            }
            reims_wlan_pci_interrupt(s, REIMS_WLAN_INT_RADIO);
        }
        return;
    }
    case REIMS_WLAN_MSG_RX_FRAMES:
        reims_wlan_batch_iter(&it, msg, len);
        while (reims_wlan_batch_next(&it)) {
            reims_wlan_pci_rx_frame(s, it.frame, it.frame_len);
        }
        return;
    default:
        trace_reims_wlan_pci_radio_message(msg[0]);
        return;
    }
}

/* The socket reads: whole SEQPACKET messages at a time, until dry. */
static void reims_wlan_pci_radio_read(void *opaque)
{
    ReimsWlanPCIState *s = opaque;
    ssize_t n;

    while ((n = recv(s->radio_fd, s->rx_msg, sizeof s->rx_msg,
                     MSG_DONTWAIT)) > 0) {
        if ((size_t)n == sizeof s->rx_msg) {
            /* Truncated: a batch bigger than a receive. Dropped whole. */
            s->stat_drop++;
            trace_reims_wlan_pci_drop("oversized batch");
            continue;
        }
        reims_wlan_pci_radio_message(s, s->rx_msg, n);
    }
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
        return; /* dry, not down */
    }
    trace_reims_wlan_pci_radio_event(0);
    reims_wlan_pci_radio_down(s);
}

/* The socket is read while the VM runs, as reading it writes the guest's
 * ring; a stopped VM's messages wait in the socket. */
static void reims_wlan_pci_radio_watch(ReimsWlanPCIState *s)
{
    if (s->radio_fd < 0 || s->connecting) {
        return;
    }
    qemu_set_fd_handler(s->radio_fd,
                        s->vm_running ? reims_wlan_pci_radio_read : NULL,
                        NULL, s);
}

/* A connect that answered EINPROGRESS/EAGAIN completes writable. */
static void reims_wlan_pci_radio_writable(void *opaque)
{
    ReimsWlanPCIState *s = opaque;
    int err = 0;
    socklen_t len = sizeof err;

    if (getsockopt(s->radio_fd, SOL_SOCKET, SO_ERROR, &err, &len) != 0 ||
        err != 0) {
        reims_wlan_pci_radio_down(s);
        return;
    }
    s->connecting = false;
    reims_wlan_pci_radio_watch(s);
    /* REG_RADIO still reads 0: up is the helper's Hello, not the socket. */
}

/* Tries the helper once; arms the timer again on any failure. */
static void reims_wlan_pci_reconnect(void *opaque)
{
    ReimsWlanPCIState *s = opaque;
    struct sockaddr_un addr;
    int fd;

    if (!s->radio_path || s->radio_fd >= 0) {
        return;
    }
    fd = qemu_socket(PF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK,
                     0);
    if (fd < 0) {
        reims_wlan_pci_reconnect_arm(s);
        return;
    }
    memset(&addr, 0, sizeof addr);
    addr.sun_family = AF_UNIX;
    if (strlen(s->radio_path) >= sizeof addr.sun_path) {
        error_report("reims-wlan-pci: radio path %s too long", s->radio_path);
        close(fd);
        return; /* permanent: a retry would say the same */
    }
    memcpy(addr.sun_path, s->radio_path, strlen(s->radio_path));
    if (connect(fd, (struct sockaddr *)&addr, sizeof addr) == 0) {
        s->radio_fd = fd;
        s->connecting = false;
        reims_wlan_pci_radio_watch(s);
        return;
    }
    if (errno == EAGAIN || errno == EALREADY || errno == EINPROGRESS) {
        /* The helper's backlog is full: the connect may still land. */
        s->radio_fd = fd;
        s->connecting = true;
        qemu_set_fd_handler(fd, NULL, reims_wlan_pci_radio_writable, s);
        return;
    }
    trace_reims_wlan_pci_radio_connect(s->radio_path, errno);
    close(fd);
    reims_wlan_pci_reconnect_arm(s);
}

/* One control register write that becomes one wire message. */
static void reims_wlan_pci_send_mac(ReimsWlanPCIState *s)
{
    uint8_t msg[7];

    if (s->radio_caps & REIMS_WLAN_CAP_IDENTITIES) {
        reims_wlan_pci_send_identity(s, 0, true, s->mac);
        return;
    }
    msg[0] = REIMS_WLAN_MSG_SET_MAC;
    memcpy(msg + 1, s->mac, 6);
    if (reims_wlan_pci_radio_send(s, msg, sizeof msg) < 0) {
        s->stat_drop++;
    }
}

static bool reims_wlan_pci_send_channel(ReimsWlanPCIState *s, uint16_t chan)
{
    uint8_t msg[3];

    msg[0] = REIMS_WLAN_MSG_SET_CHANNEL;
    reims_wlan_wire_put16(msg + 1, chan);
    if (reims_wlan_pci_radio_send(s, msg, sizeof msg) < 0) {
        s->stat_drop++;
        return false;
    }
    return true;
}

/* The channel the guest asked for last goes to the helper, unless the
 * helper is already on it; a retune comes at most once per gap, and one
 * asked for sooner waits for the gap's end, when the timer sends whatever
 * the guest asked for last by then. */
static void reims_wlan_pci_channel_flush(ReimsWlanPCIState *s)
{
    int64_t now = qemu_clock_get_ms(QEMU_CLOCK_REALTIME);

    if (s->channel == 0 || s->channel == s->channel_sent) {
        return;
    }
    if (now - s->channel_sent_ms < REIMS_WLAN_PCI_CHANNEL_GAP_MS) {
        if (!timer_pending(s->channel_timer)) {
            timer_mod(s->channel_timer,
                      s->channel_sent_ms + REIMS_WLAN_PCI_CHANNEL_GAP_MS);
        }
        trace_reims_wlan_pci_channel_deferred(s->channel);
        return;
    }
    if (reims_wlan_pci_send_channel(s, s->channel)) {
        s->channel_sent = s->channel;
        s->channel_sent_ms = now;
    }
}

static void reims_wlan_pci_channel_timer(void *opaque)
{
    reims_wlan_pci_channel_flush(opaque);
}

/* ------------------------------------------------------------------ *
 * RX: the radio to the guest's ring
 * ------------------------------------------------------------------ */

static void reims_wlan_pci_rx_frame(ReimsWlanPCIState *s,
                                    const uint8_t *frame, size_t len)
{
    uint8_t raw[REIMS_WLAN_DESC_SIZE];
    uint64_t slot;
    uint32_t capacity;

    if (!(s->control & REIMS_WLAN_CTRL_ENABLE)) {
        s->stat_drop++;
        return;
    }
    if (!reims_wlan_count_valid(s->rx.count)) {
        s->stat_drop++;
        trace_reims_wlan_pci_drop("rx ring not configured");
        return;
    }
    if (s->rx.producer - s->rx.consumer >= s->rx.count) {
        s->stat_drop++;
        trace_reims_wlan_pci_drop("rx ring full");
        return;
    }

    slot = s->rx.base + (uint64_t)(s->rx.producer % s->rx.count) *
           REIMS_WLAN_DESC_SIZE;
    if (pci_dma_read(&s->dev, slot, raw, sizeof raw) != MEMTX_OK) {
        s->stat_drop++;
        trace_reims_wlan_pci_drop("rx descriptor unreadable");
        return;
    }
    capacity = ldl_le_p(raw);
    if (len > capacity ||
        pci_dma_write(&s->dev, ldq_le_p(raw + 8), frame, len) != MEMTX_OK) {
        s->stat_drop++;
        trace_reims_wlan_pci_drop("rx buffer too small");
        return;
    }
    /* LEN answers with the frame's length; FLAGS and ADDR the guest wrote. */
    stl_le_p(raw, (uint32_t)len);
    if (pci_dma_write(&s->dev, slot, raw, sizeof raw) != MEMTX_OK) {
        s->stat_drop++;
        return;
    }
    s->rx.producer++;
    s->stat_rx++;
    trace_reims_wlan_pci_rx_frame(len, s->rx.producer);
    reims_wlan_pci_interrupt(s, REIMS_WLAN_INT_RX);
}

/* ------------------------------------------------------------------ *
 * TX: the guest's ring to the radio
 * ------------------------------------------------------------------ */

/* Where the guest's frames go: the synthetic AP takes what belongs to its
 * BSS and the radio sees the rest - AWDL above all, which is the reason
 * the card exists. */
static void reims_wlan_pci_ap_input(ReimsWlanPCIState *s,
                                    const uint8_t *frame, size_t len)
{
    uint8_t msg[3 + 2 + REIMS_WLAN_MAX_FRAME];
    ReimsWlanBatch batch;

    if (reims_wlan_ap_input(s, frame, len)) {
        s->stat_tx++;
        return;
    }

    /* One frame per message; the batch format lets a future device coalesce
     * a TX storm, which the helper already decodes. */
    if (!reims_wlan_batch_begin(&batch, msg, sizeof msg,
                                REIMS_WLAN_MSG_TX_FRAMES) ||
        !reims_wlan_batch_add(&batch, frame, len)) {
        s->stat_drop++;
        trace_reims_wlan_pci_drop("frame too large");
        return;
    }
    if (reims_wlan_pci_radio_send(s, msg, reims_wlan_batch_end(&batch)) < 0) {
        s->stat_drop++;
        trace_reims_wlan_pci_drop("radio down or stalled");
    } else {
        s->stat_tx++;
    }
}

static void reims_wlan_pci_tx_drain(ReimsWlanPCIState *s)
{
    uint32_t drained = 0;

    if (!(s->control & REIMS_WLAN_CTRL_ENABLE) ||
        !reims_wlan_count_valid(s->tx.count)) {
        return;
    }

    /* Bounded by the ring's size: a guest that moved the producer to an
     * absurd value is served one lap, not stuck behind. */
    while (s->tx.consumer != s->tx.producer && drained < s->tx.count) {
        uint8_t raw[REIMS_WLAN_DESC_SIZE];
        uint64_t slot;
        uint32_t len;

        slot = s->tx.base + (uint64_t)(s->tx.consumer % s->tx.count) *
               REIMS_WLAN_DESC_SIZE;
        if (pci_dma_read(&s->dev, slot, raw, sizeof raw) != MEMTX_OK) {
            break;
        }
        len = ldl_le_p(raw);
        s->tx.consumer++;
        drained++;
        if (len == 0) {
            continue;
        }
        if (len > REIMS_WLAN_MAX_FRAME ||
            pci_dma_read(&s->dev, ldq_le_p(raw + 8), s->frame,
                         len) != MEMTX_OK) {
            s->stat_drop++;
            continue;
        }
        reims_wlan_pci_ap_input(s, s->frame, len);
        trace_reims_wlan_pci_tx_frame(len, s->tx.producer, s->tx.consumer);
    }
    if (drained) {
        reims_wlan_pci_interrupt(s, REIMS_WLAN_INT_TX);
    }
}

/* ------------------------------------------------------------------ *
 * Registers
 * ------------------------------------------------------------------ */

static uint64_t reims_wlan_pci_read(void *opaque, hwaddr addr, unsigned size)
{
    ReimsWlanPCIState *s = opaque;

    switch (addr) {
    case REIMS_WLAN_REG_ID:
        return 0x52574c50; /* "RWLP" */
    case REIMS_WLAN_REG_VERSION:
        return 1;
    case REIMS_WLAN_REG_RADIO:
        return s->radio_hello ? 1 : 0;
    case REIMS_WLAN_REG_CAPS:
        return s->radio_caps;
    case REIMS_WLAN_REG_AWDL_SEQ:
        return s->awdl_seq;
    case REIMS_WLAN_REG_AWDL_STATUS:
        return s->awdl_status;
    case REIMS_WLAN_REG_CHANNEL:
        return s->channel;
    case REIMS_WLAN_REG_INT_STATUS:
        return s->int_status;
    case REIMS_WLAN_REG_INT_ENABLE:
        return s->int_enable;
    case REIMS_WLAN_REG_CONTROL:
        return s->control;
    case REIMS_WLAN_REG_STAT_RX:
        return s->stat_rx;
    case REIMS_WLAN_REG_STAT_TX:
        return s->stat_tx;
    case REIMS_WLAN_REG_STAT_DROP:
        return s->stat_drop;
    case REIMS_WLAN_REG_RX_BASE:
        return s->rx.base;
    case REIMS_WLAN_REG_RX_COUNT:
        return s->rx.count;
    case REIMS_WLAN_REG_RX_PRODUCER:
        return s->rx.producer;
    case REIMS_WLAN_REG_RX_CONSUMER:
        return s->rx.consumer;
    case REIMS_WLAN_REG_TX_BASE:
        return s->tx.base;
    case REIMS_WLAN_REG_TX_COUNT:
        return s->tx.count;
    case REIMS_WLAN_REG_TX_CONSUMER:
        return s->tx.consumer;
    case REIMS_WLAN_REG_TX_PRODUCER:
        return s->tx.producer;
    default:
        return 0;
    }
}

static void reims_wlan_pci_write(void *opaque, hwaddr addr, uint64_t val,
                                 unsigned size)
{
    ReimsWlanPCIState *s = opaque;

    trace_reims_wlan_pci_mmio_write(addr, val, size);
    switch (addr) {
    case REIMS_WLAN_REG_INT_STATUS:
        s->int_status &= ~(uint32_t)val; /* write a 1 to clear */
        return;
    case REIMS_WLAN_REG_INT_ENABLE:
    case REIMS_WLAN_REG_CONTROL: {
        /* a bit that was pending before it was enabled signals now: the
         * guest that enables last hears what came first */
        uint32_t armed = reims_wlan_pci_int_armed(s);

        if (addr == REIMS_WLAN_REG_INT_ENABLE) {
            s->int_enable = (uint32_t)val;
        } else {
            s->control = (uint32_t)val;
        }
        armed = reims_wlan_pci_int_armed(s) & ~armed;
        if (armed) {
            reims_wlan_pci_interrupt(s, armed);
        }
        return;
    }
    case REIMS_WLAN_REG_MAC_LO:
        s->mac[0] = val & 0xff;
        s->mac[1] = (val >> 8) & 0xff;
        s->mac[2] = (val >> 16) & 0xff;
        s->mac[3] = (val >> 24) & 0xff;
        return;
    case REIMS_WLAN_REG_MAC_HI:
        s->mac[4] = val & 0xff;
        s->mac[5] = (val >> 8) & 0xff;
        return;
    case REIMS_WLAN_REG_MAC_KICK:
        s->mac_valid = true;
        reims_wlan_pci_send_mac(s);
        return;
    case REIMS_WLAN_REG_AWDL_LO:
        reims_wlan_wire_put32(s->awdl_stage, val);
        return;
    case REIMS_WLAN_REG_AWDL_HI:
        reims_wlan_wire_put16(s->awdl_stage + 4, val);
        return;
    case REIMS_WLAN_REG_AWDL_ENABLE:
        s->awdl_enable = val;
        return;
    case REIMS_WLAN_REG_AWDL_KICK:
        if (s->awdl_status == 1) {
            return; /* at most one pending request */
        }
        s->awdl_seq = val;
        if (!(s->radio_caps & REIMS_WLAN_CAP_IDENTITIES)) {
            s->awdl_status = 5;
        } else if (s->awdl_enable > 1) {
            s->awdl_status = 3;
        } else {
            reims_wlan_pci_send_identity(s, 1, s->awdl_enable, s->awdl_stage);
        }
        return;
    case REIMS_WLAN_REG_CHANNEL_REQ:
        /* a number no band has is not passed on, nor cut down to one it
         * has; past that, the helper's regulatory list decides what the
         * radio is on, and the next S2-style test is the authority on that */
        if (val == 0 || val > REIMS_WLAN_PCI_CHANNEL_MAX) {
            trace_reims_wlan_pci_channel_rejected(val);
            return;
        }
        s->channel = (uint16_t)val;
        reims_wlan_pci_channel_flush(s);
        return;
    case REIMS_WLAN_REG_RX_BASE:
        s->rx.base = val;
        return;
    case REIMS_WLAN_REG_RX_COUNT:
        s->rx.count = (uint32_t)val;
        s->rx.producer = s->rx.consumer = 0;
        return;
    case REIMS_WLAN_REG_RX_CONSUMER:
        s->rx.consumer = (uint32_t)val;
        return;
    case REIMS_WLAN_REG_TX_BASE:
        s->tx.base = val;
        return;
    case REIMS_WLAN_REG_TX_COUNT:
        s->tx.count = (uint32_t)val;
        s->tx.producer = s->tx.consumer = 0;
        return;
    case REIMS_WLAN_REG_TX_PRODUCER:
        s->tx.producer = (uint32_t)val;
        return;
    case REIMS_WLAN_REG_TX_KICK:
        reims_wlan_pci_tx_drain(s);
        return;
    default:
        return;
    }
}

static const MemoryRegionOps reims_wlan_pci_ops = {
    .read = reims_wlan_pci_read,
    .write = reims_wlan_pci_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = {
        .min_access_size = 4,
        .max_access_size = 8,
        .unaligned = false,
    },
    .impl = {
        .min_access_size = 4,
        .max_access_size = 8,
    },
};

/* ------------------------------------------------------------------ *
 * Device life
 * ------------------------------------------------------------------ */

/* A stopped VM - paused, migrating, saving - gets no DMA: the socket waits
 * unread and the beacon lapses until it runs again. */
static void reims_wlan_pci_vm_state_change(void *opaque, bool running,
                                           RunState state)
{
    ReimsWlanPCIState *s = opaque;

    s->vm_running = running;
    reims_wlan_pci_radio_watch(s);
    reims_wlan_ap_run(s, running);
}

static void reims_wlan_pci_realize(PCIDevice *pdev, Error **errp)
{
    ReimsWlanPCIState *s = REIMS_WLAN_PCI(pdev);
    int ret;

    ret = msi_init(pdev, 0, 1, true, false, errp);
    if (ret < 0) {
        return;
    } else if (ret > 0) {
        error_setg(errp, "reims-wlan-pci needs MSI, and this machine has "
                   "MSI broken");
        return;
    }

    memory_region_init_io(&s->mmio, OBJECT(s), &reims_wlan_pci_ops, s,
                          "reims-wlan-pci", REIMS_WLAN_PCI_REGS_SIZE);
    pci_register_bar(pdev, 0, PCI_BASE_ADDRESS_SPACE_MEMORY, &s->mmio);

    s->radio_fd = -1;
    s->vm_running = runstate_is_running();
    s->vm_state = qemu_add_vm_change_state_handler(
        reims_wlan_pci_vm_state_change, s);
    s->channel_timer = timer_new_ms(QEMU_CLOCK_REALTIME,
                                    reims_wlan_pci_channel_timer, s);
    s->channel_sent_ms = -REIMS_WLAN_PCI_CHANNEL_GAP_MS;
    s->reconnect = timer_new_ms(QEMU_CLOCK_REALTIME, reims_wlan_pci_reconnect,
                                s);
    if (s->radio_path) {
        /* Try at once: the helper outlives the VM, so on a VM restart it is
         * usually already there. */
        timer_mod(s->reconnect, qemu_clock_get_ms(QEMU_CLOCK_REALTIME));
    }

    reims_wlan_ap_net_init(s);
    reims_wlan_ap_start(s);
}

static void reims_wlan_pci_exit(PCIDevice *pdev)
{
    ReimsWlanPCIState *s = REIMS_WLAN_PCI(pdev);

    qemu_del_vm_change_state_handler(s->vm_state);
    s->vm_state = NULL;
    reims_wlan_ap_stop(s);
    reims_wlan_ap_net_exit(s);
    timer_free(s->channel_timer);
    s->channel_timer = NULL;
    timer_del(s->reconnect);
    timer_free(s->reconnect);
    if (s->radio_fd >= 0) {
        qemu_set_fd_handler(s->radio_fd, NULL, NULL, NULL);
        close(s->radio_fd);
        s->radio_fd = -1;
    }
    msi_uninit(pdev);
}

static void reims_wlan_pci_reset(Object *obj, ResetType type)
{
    ReimsWlanPCIState *s = REIMS_WLAN_PCI(obj);

    /* The rings and their indices are the guest's to republish; the radio
     * link is the host's and outlives a guest reboot, which is the whole
     * point of the helper running beside QEMU. */
    memset(&s->rx, 0, sizeof s->rx);
    memset(&s->tx, 0, sizeof s->tx);
    s->int_status = 0;
    s->int_enable = 0;
    s->control = 0;
    s->mac_valid = false;
    s->awdl_enabled = false;
    s->awdl_enable = 0;
    s->awdl_seq = 0;
    memset(s->awdl_mac, 0, 6);
    /* Closing the connection releases both helper contexts before reconnect. */
    reims_wlan_pci_radio_down(s);
    s->channel = 0;
    timer_del(s->channel_timer);
    s->stat_rx = s->stat_tx = s->stat_drop = 0;
    reims_wlan_ap_reset(s);
}

/* post_load: a restored process has no socket; the timer dials again. */
static int reims_wlan_pci_post_load(void *opaque, int version_id)
{
    ReimsWlanPCIState *s = opaque;

    if (s->radio_path && s->radio_fd < 0) {
        timer_mod(s->reconnect, qemu_clock_get_ms(QEMU_CLOCK_REALTIME));
    }
    return 0;
}

static const VMStateDescription vmstate_reims_wlan_ring = {
    .name = "reims-wlan-pci-ring",
    .version_id = 1,
    .minimum_version_id = 1,
    .fields = (const VMStateField[]) {
        VMSTATE_UINT64(base, ReimsWlanRing),
        VMSTATE_UINT32(count, ReimsWlanRing),
        VMSTATE_UINT32(producer, ReimsWlanRing),
        VMSTATE_UINT32(consumer, ReimsWlanRing),
        VMSTATE_END_OF_LIST()
    }
};

/* The AP's association, so that a restored guest is still joined; a BSS no
 * one joined has nothing worth sending. */
static bool reims_wlan_ap_state_needed(void *opaque)
{
    ReimsWlanPCIState *s = opaque;

    return s->ap.associated || s->ap.sta_valid;
}

static const VMStateDescription vmstate_reims_wlan_ap = {
    .name = "reims-wlan-pci/ap",
    .version_id = 1,
    .minimum_version_id = 1,
    .needed = reims_wlan_ap_state_needed,
    .fields = (const VMStateField[]) {
        VMSTATE_BOOL(ap.associated, ReimsWlanPCIState),
        VMSTATE_UINT16(ap.seq, ReimsWlanPCIState),
        VMSTATE_UINT64(ap.tspec, ReimsWlanPCIState),
        VMSTATE_UINT8_ARRAY(ap.sta, ReimsWlanPCIState, 6),
        VMSTATE_BOOL(ap.sta_valid, ReimsWlanPCIState),
        VMSTATE_END_OF_LIST()
    }
};

static bool reims_wlan_identities_needed(void *opaque)
{
    ReimsWlanPCIState *s = opaque;
    return s->mac_valid || s->awdl_enabled;
}

static const VMStateDescription vmstate_reims_wlan_identities = {
    .name = "reims-wlan-pci/identities",
    .version_id = 1,
    .minimum_version_id = 1,
    .needed = reims_wlan_identities_needed,
    .fields = (const VMStateField[]) {
        VMSTATE_BOOL(mac_valid, ReimsWlanPCIState),
        VMSTATE_BOOL(awdl_enabled, ReimsWlanPCIState),
        VMSTATE_UINT8_ARRAY(awdl_mac, ReimsWlanPCIState, 6),
        VMSTATE_UINT8_ARRAY(awdl_stage, ReimsWlanPCIState, 6),
        VMSTATE_UINT32(awdl_enable, ReimsWlanPCIState),
        VMSTATE_UINT32(awdl_seq, ReimsWlanPCIState),
        VMSTATE_END_OF_LIST()
    }
};

static const VMStateDescription vmstate_reims_wlan_pci = {
    .name = "reims-wlan-pci",
    .version_id = 1,
    .minimum_version_id = 1,
    .post_load = reims_wlan_pci_post_load,
    .fields = (const VMStateField[]) {
        VMSTATE_PCI_DEVICE(dev, ReimsWlanPCIState),
        VMSTATE_UINT32(int_status, ReimsWlanPCIState),
        VMSTATE_UINT32(int_enable, ReimsWlanPCIState),
        VMSTATE_UINT32(control, ReimsWlanPCIState),
        VMSTATE_UINT16(channel, ReimsWlanPCIState),
        VMSTATE_UINT8_ARRAY(mac, ReimsWlanPCIState, 6),
        VMSTATE_UINT32(stat_rx, ReimsWlanPCIState),
        VMSTATE_UINT32(stat_tx, ReimsWlanPCIState),
        VMSTATE_UINT32(stat_drop, ReimsWlanPCIState),
        VMSTATE_STRUCT(rx, ReimsWlanPCIState, 0, vmstate_reims_wlan_ring,
                       ReimsWlanRing),
        VMSTATE_STRUCT(tx, ReimsWlanPCIState, 0, vmstate_reims_wlan_ring,
                       ReimsWlanRing),
        VMSTATE_END_OF_LIST()
    },
    .subsections = (const VMStateDescription * const []) {
        &vmstate_reims_wlan_ap,
        &vmstate_reims_wlan_identities,
        NULL
    }
};

static const Property reims_wlan_pci_properties[] = {
    /* The reims-wifi-radio helper's SEQPACKET socket. Without it the card
     * is a card with no antenna: RADIO reads 0 and stays there. */
    DEFINE_PROP_STRING("radio", ReimsWlanPCIState, radio_path),
    /* The synthetic AP's uplink. Without it the BSS exists and answers,
     * and the bridge has nowhere to send: only AWDL works. */
    DEFINE_NIC_PROPERTIES(ReimsWlanPCIState, conf),
    /* Isolation knobs for debugging the join; see the state's fields. */
    DEFINE_PROP_BOOL("x-ap-quiet", ReimsWlanPCIState, ap_quiet, false),
    DEFINE_PROP_BOOL("x-ap-silent", ReimsWlanPCIState, ap_silent, false),
    DEFINE_PROP_BOOL("x-ap-noassoc", ReimsWlanPCIState, ap_noassoc, false),
    DEFINE_PROP_BOOL("x-no-bridge-rx", ReimsWlanPCIState, no_bridge_rx, false),
};

static void reims_wlan_pci_class_init(ObjectClass *klass, const void *data)
{
    DeviceClass *dc = DEVICE_CLASS(klass);
    PCIDeviceClass *k = PCI_DEVICE_CLASS(klass);
    ResettableClass *rc = RESETTABLE_CLASS(klass);

    k->realize = reims_wlan_pci_realize;
    k->exit = reims_wlan_pci_exit;
    k->vendor_id = REIMS_WLAN_PCI_VENDOR_ID;
    k->device_id = REIMS_WLAN_PCI_DEVICE_ID;
    k->revision = REIMS_WLAN_PCI_REVISION;
    k->class_id = PCI_CLASS_NETWORK_OTHER;
    set_bit(DEVICE_CATEGORY_NETWORK, dc->categories);
    dc->desc = "Reims Wi-Fi radio (host wlan passthrough)";
    rc->phases.hold = reims_wlan_pci_reset;
    dc->vmsd = &vmstate_reims_wlan_pci;
    device_class_set_props(dc, reims_wlan_pci_properties);
}

static const TypeInfo reims_wlan_pci_info = {
    .name          = TYPE_REIMS_WLAN_PCI,
    .parent        = TYPE_PCI_DEVICE,
    .instance_size = sizeof(ReimsWlanPCIState),
    .class_init    = reims_wlan_pci_class_init,
    .interfaces    = (const InterfaceInfo[]) {
        { INTERFACE_CONVENTIONAL_PCI_DEVICE },
        { },
    },
};

static void reims_wlan_pci_register_types(void)
{
    type_register_static(&reims_wlan_pci_info);
}

type_init(reims_wlan_pci_register_types)

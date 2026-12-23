/*
 * usb-bt-hci: a USB Bluetooth controller backed by a host controller
 *
 * The guest sees a USB Bluetooth dongle; its HCI traffic goes to a host
 * controller, by one of two backends:
 *
 * - usbfs=: the host's USB Bluetooth adapter itself, through its usbfs file
 *   (/dev/bus/usb/BBB/DDD, or one passed with getfd), which needs no
 *   privilege beyond opening that file. The device takes the adapter's
 *   interfaces from the host's driver (btusb), which has set the adapter
 *   up, firmware and all, and which leaves it set up when it lets go; it
 *   relays raw HCI over the adapter's endpoints, and hands the interfaces
 *   back to the host's driver when it goes away or QEMU exits.
 * - hci= or fd=: Linux's HCI user channel (HCI_CHANNEL_USER) of a host
 *   controller, which gives this device the controller alone while it holds
 *   the socket, and which needs CAP_NET_ADMIN.
 *
 * Either way the guest's resets, SET_INTERFACE requests and vendor requests
 * never reach the hardware. Commands come on EP0 (class requests), events
 * go out on EP1 IN, ACL data on EP2. SCO over the isochronous interface is
 * not carried: its endpoints answer empty.
 *
 * The descriptors are a MediaTek MT7921's, with the IDs of an MT7922
 * module (13d3:3568), which macOS's bluetoothd drives as a supported
 * external dongle.
 *
 * Copyright (c) 2026
 *
 * This work is licensed under the terms of the GNU GPL, version 2 or later.
 * See the COPYING file in the top-level directory.
 */

#include "qemu/osdep.h"
#include <sys/ioctl.h>
#include <sys/uio.h>
#include <linux/usbdevice_fs.h>
#include "qapi/error.h"
#include "qemu/error-report.h"
#include "qemu/main-loop.h"
#include "qemu/module.h"
#include "qemu/queue.h"
#include "qemu/sockets.h"
#include "qemu/timer.h"
#include "hw/core/qdev-properties.h"
#include "hw/usb/mtk-adv.h"
#include "hw/usb/usb.h"
#include "migration/vmstate.h"
#include "monitor/monitor.h"
#include "system/system.h"
#include "desc.h"
#include "qom/object.h"
#include "trace.h"

/* Linux's <net/bluetooth/hci_sock.h>, which libc does not ship */
#ifndef AF_BLUETOOTH
#define AF_BLUETOOTH 31
#endif
#define BTPROTO_HCI       1
#define HCI_CHANNEL_USER  1
#define HCIDEVDOWN        _IOW('H', 202, int)

struct sockaddr_hci {
    sa_family_t    hci_family;
    unsigned short hci_dev;
    unsigned short hci_channel;
};

#define USB_CLASS_WIRELESS_CONTROLLER  0xe0
#define USB_CLASS_MISC                 0xef
#define ClassDeviceOutRequest \
        ((USB_DIR_OUT | USB_TYPE_CLASS | USB_RECIP_DEVICE) << 8)

/*
 * MediaTek's vendor requests. macOS's bluetoothd reads the chip's ID
 * (0x70010200) before it starts HCI on an SRS dongle, and fails the
 * controller where the read fails. The answers are an MT7921's (hardware
 * 0x7961, firmware 0x8a01, flavor 0x18). Other registers stall: among them
 * 0x80000008, the first read of a guest firmware loader (AirportMtkBtFw),
 * which then leaves the device alone, as the firmware is the host's to load.
 * UHW register writes are taken and dropped.
 */
#define MTK_REQ_REG_READ   0x63
#define MTK_UHW_WRITE      0x5e    /* bmRequestType */
#define MTK_REQ_UHW_WRITE  0x02

/*
 * WMT, MediaTek's chip management protocol: a command is HCI command
 * 0xfc6f sent with class request 0x01 (value 0x30), and its answer, event
 * 0xe4, is read back with vendor request 0x01 (value 0x30), not on the
 * event endpoint. The host's driver has powered the chip on and loaded its
 * firmware, so the device answers every WMT command itself, as an MT7921
 * answers one that succeeded (e4 05 02 <op> 01 00 00), and sends none to
 * the chip.
 */
#define MTK_REQ_WMT        0x01
#define MTK_WMT_OPCODE     0xfc6f
#define MTK_WMT_REPLIES    8

static const struct {
    uint32_t reg;
    uint32_t value;
} mtk_regs[] = {
    { 0x70010200, 0x00007961 },     /* device ID */
    { 0x80021004, 0x00008a01 },     /* firmware version */
    { 0x70010020, 0x00000018 },     /* flavor */
};

/* H:4 packet indicators */
#define HCI_COMMAND_PKT  0x01
#define HCI_ACLDATA_PKT  0x02
#define HCI_SCODATA_PKT  0x03
#define HCI_EVENT_PKT    0x04
#define HCI_ISODATA_PKT  0x05

#define HCI_EVENT_HDR_SIZE  2
#define HCI_EVENT_MAX       (HCI_EVENT_HDR_SIZE + 0xff)
#define HCI_ACL_HDR_SIZE    4
#define HCI_ACL_MAX         (HCI_ACL_HDR_SIZE + 0xffff)

/* packets queued toward the guest, per queue, before the socket is no
 * longer read */
#define BT_QUEUE_MAX     256

/* usbfs: ACL transfers kept in flight from the adapter, and their size */
#define BT_USBFS_ACL_URBS  4
#define BT_USBFS_ACL_SIZE  4096
/* the adapter's interfaces, at most, that the device takes */
#define BT_USBFS_IFACES    8
/*
 * A transfer the host will not take now (it is suspending, or suspended) is
 * tried again later, first after 100 ms, then after twice as long each time,
 * to 2 s at most. A transfer from the adapter that fails this many times in
 * a row is tried again the same way, not at once, so that one that fails as
 * soon as it is submitted (-EPROTO) does not keep QEMU busy.
 */
#define BT_USBFS_RETRY_MIN_MS  100
#define BT_USBFS_RETRY_MAX_MS  2000
#define BT_USBFS_URB_ERRORS    4
/* the guest's commands and ACL, at most, that wait for the host to take
 * them; more are dropped */
#define BT_USBFS_OUT_WAIT      64

#define EP_EVT   1
#define EP_ACL   2
#define EP_SCO   3
#define EP_MTK   10

#define TYPE_USB_BT_HCI "usb-bt-hci"
OBJECT_DECLARE_SIMPLE_TYPE(USBBtHciState, USB_BT_HCI)

typedef struct BtPacket {
    QSIMPLEQ_ENTRY(BtPacket) next;
    size_t len;
    size_t off;
    uint8_t data[];
} BtPacket;

typedef struct BtQueue {
    QSIMPLEQ_HEAD(, BtPacket) head;
    unsigned count;
} BtQueue;

enum { BT_URB_EVT, BT_URB_ACL, BT_URB_OUT };

/* a transfer to or from the host adapter, over usbfs */
typedef struct BtUrb {
    USBBtHciState *s;
    int kind;
    bool busy;
    /* failures in a row, of a transfer from the adapter */
    unsigned errors;
    uint8_t *buf;
    QLIST_ENTRY(BtUrb) next;
    QSIMPLEQ_ENTRY(BtUrb) wait;
    struct usbdevfs_urb urb;    /* last: it ends in a flexible array */
} BtUrb;

struct USBBtHciState {
    USBDevice dev;

    /* properties */
    uint32_t hci;
    char *fd_name;
    char *usbfs_name;

    /* the HCI socket, or the adapter's usbfs file where usbfs */
    int fd;
    bool usbfs;
    bool reading;
    USBEndpoint *ep_evt;
    USBEndpoint *ep_acl;
    BtQueue evt;
    BtQueue acl;

    /* ACL from the guest, until a whole packet is in */
    uint8_t *acl_out;
    size_t acl_out_len;

    uint8_t *rx;
    unsigned unknown_logged;

    /* WMT answers, by op, waiting for the guest's read */
    uint8_t wmt_reply[MTK_WMT_REPLIES];
    unsigned wmt_replies;

    /* the guest's LE advertising sets, as the MT7921's firmware needs them */
    MtkAdvState mtk_adv;

    /* usbfs: the adapter's interfaces, endpoints and transfers */
    unsigned usbfs_ifaces;
    uint8_t ep_int_in;
    uint8_t ep_bulk_in;
    uint8_t ep_bulk_out;
    uint16_t int_mps;
    bool usbfs_gone;
    BtUrb *evt_urb;
    BtUrb *acl_urbs[BT_USBFS_ACL_URBS];
    QLIST_HEAD(, BtUrb) out_urbs;
    /* the guest's transfers that the host did not take yet, in order */
    QSIMPLEQ_HEAD(, BtUrb) out_wait;
    unsigned out_waiting;
    /* tries again what the host did not take, or what kept failing */
    QEMUTimer *retry;
    int64_t retry_ms;
    /* what came in so far of an event, and of ACL */
    uint8_t evt_in[HCI_EVENT_MAX];
    size_t evt_in_len;
    uint8_t *acl_in;
    size_t acl_in_len;
    Notifier exit;
};

static void usbfs_resume(USBBtHciState *s);
static void usbfs_restart(USBBtHciState *s);
static void usbfs_send(USBBtHciState *s, uint8_t type, const uint8_t *data,
                       size_t len);

enum {
    STR_MANUFACTURER = 1,
    STR_PRODUCT,
    STR_SERIALNUMBER,
};

static const USBDescStrings desc_strings = {
    [STR_MANUFACTURER] = "MediaTek Inc.",
    [STR_PRODUCT]      = "Wireless_Device",
    [STR_SERIALNUMBER] = "000000000",
};

#define BT_IFACE_CLASS                              \
    .bInterfaceClass    = USB_CLASS_WIRELESS_CONTROLLER, \
    .bInterfaceSubClass = 0x01,                     \
    .bInterfaceProtocol = 0x01

#define SCO_ALT(alt, mps)                                               \
    {                                                                   \
        .bInterfaceNumber  = 1,                                         \
        .bAlternateSetting = (alt),                                     \
        .bNumEndpoints     = 2,                                         \
        BT_IFACE_CLASS,                                                 \
        .eps = (USBDescEndpoint[]) {                                    \
            {                                                           \
                .bEndpointAddress = USB_DIR_IN | EP_SCO,                \
                .bmAttributes     = USB_ENDPOINT_XFER_ISOC,             \
                .wMaxPacketSize   = (mps),                              \
                .bInterval        = 4,                                  \
            }, {                                                        \
                .bEndpointAddress = USB_DIR_OUT | EP_SCO,               \
                .bmAttributes     = USB_ENDPOINT_XFER_ISOC,             \
                .wMaxPacketSize   = (mps),                              \
                .bInterval        = 4,                                  \
            },                                                          \
        },                                                              \
    }

#define MTK_ALT(alt, mps)                                               \
    {                                                                   \
        .bInterfaceNumber  = 2,                                         \
        .bAlternateSetting = (alt),                                     \
        .bNumEndpoints     = 2,                                         \
        BT_IFACE_CLASS,                                                 \
        .eps = (USBDescEndpoint[]) {                                    \
            {                                                           \
                .bEndpointAddress = USB_DIR_IN | EP_MTK,                \
                .bmAttributes     = USB_ENDPOINT_XFER_INT,              \
                .wMaxPacketSize   = (mps),                              \
                .bInterval        = 1,                                  \
            }, {                                                        \
                .bEndpointAddress = USB_DIR_OUT | EP_MTK,               \
                .bmAttributes     = USB_ENDPOINT_XFER_INT,              \
                .wMaxPacketSize   = (mps),                              \
                .bInterval        = 1,                                  \
            },                                                          \
        },                                                              \
    }

#define BT_IFACES(bulk) {                                               \
    {                                                                   \
        .bInterfaceNumber  = 0,                                         \
        .bNumEndpoints     = 3,                                         \
        BT_IFACE_CLASS,                                                 \
        .eps = (USBDescEndpoint[]) {                                    \
            {                                                           \
                .bEndpointAddress = USB_DIR_IN | EP_EVT,                \
                .bmAttributes     = USB_ENDPOINT_XFER_INT,              \
                .wMaxPacketSize   = 16,                                 \
                .bInterval        = 1,                                  \
            }, {                                                        \
                .bEndpointAddress = USB_DIR_IN | EP_ACL,                \
                .bmAttributes     = USB_ENDPOINT_XFER_BULK,             \
                .wMaxPacketSize   = (bulk),                             \
            }, {                                                        \
                .bEndpointAddress = USB_DIR_OUT | EP_ACL,               \
                .bmAttributes     = USB_ENDPOINT_XFER_BULK,             \
                .wMaxPacketSize   = (bulk),                             \
            },                                                          \
        },                                                              \
    },                                                                  \
    SCO_ALT(0, 0),                                                      \
    SCO_ALT(1, 9),                                                      \
    SCO_ALT(2, 17),                                                     \
    SCO_ALT(3, 25),                                                     \
    SCO_ALT(4, 33),                                                     \
    SCO_ALT(5, 49),                                                     \
    SCO_ALT(6, 63),                                                     \
    MTK_ALT(0, 64),                                                     \
    MTK_ALT(1, (bulk)),                                                 \
}

static const USBDescIface desc_ifaces_high[] = BT_IFACES(512);
static const USBDescIface desc_ifaces_full[] = BT_IFACES(64);

#define BT_IAD(ifaces)                                    \
    {                                                     \
        .bFirstInterface   = 0,                           \
        .bInterfaceCount   = 3,                           \
        .bFunctionClass    = USB_CLASS_WIRELESS_CONTROLLER, \
        .bFunctionSubClass = 0x01,                        \
        .bFunctionProtocol = 0x01,                        \
        .nif = ARRAY_SIZE(ifaces),                        \
        .ifs = ifaces,                                    \
    }

static const USBDescIfaceAssoc desc_iad_high = BT_IAD(desc_ifaces_high);
static const USBDescIfaceAssoc desc_iad_full = BT_IAD(desc_ifaces_full);

#define BT_DEVICE(iad)                                                  \
    {                                                                   \
        .bcdUSB             = 0x0200,                                   \
        .bDeviceClass       = USB_CLASS_MISC,                           \
        .bDeviceSubClass    = 0x02,                                     \
        .bDeviceProtocol    = 0x01,                                     \
        .bMaxPacketSize0    = 64,                                       \
        .bNumConfigurations = 1,                                        \
        .confs = (USBDescConfig[]) {                                    \
            {                                                           \
                .bNumInterfaces      = 3,                               \
                .bConfigurationValue = 1,                               \
                .bmAttributes        = USB_CFG_ATT_ONE |                \
                                       USB_CFG_ATT_SELFPOWER |          \
                                       USB_CFG_ATT_WAKEUP,              \
                .bMaxPower           = 50,                              \
                .nif_groups          = 1,                               \
                .if_groups           = &(iad),                          \
            },                                                          \
        },                                                              \
    }

static const USBDescDevice desc_device_high = BT_DEVICE(desc_iad_high);
static const USBDescDevice desc_device_full = BT_DEVICE(desc_iad_full);

static const USBDesc desc_bt_hci = {
    .id = {
        .idVendor      = 0x13d3,
        .idProduct     = 0x3568,
        .bcdDevice     = 0x0100,
        .iManufacturer = STR_MANUFACTURER,
        .iProduct      = STR_PRODUCT,
        .iSerialNumber = STR_SERIALNUMBER,
    },
    .full = &desc_device_full,
    .high = &desc_device_high,
    .str  = desc_strings,
};

static void bt_queue_clear(BtQueue *q)
{
    BtPacket *pkt;

    while ((pkt = QSIMPLEQ_FIRST(&q->head))) {
        QSIMPLEQ_REMOVE_HEAD(&q->head, next);
        g_free(pkt);
    }
    q->count = 0;
}

static void usb_bt_hci_read(void *opaque);

static void usb_bt_hci_set_reading(USBBtHciState *s, bool on)
{
    if (s->fd < 0 || s->reading == on) {
        return;
    }
    s->reading = on;
    if (s->usbfs) {
        /* transfers from the adapter that completed while the guest's
         * queues were full wait to go again */
        if (on) {
            usbfs_resume(s);
        }
        return;
    }
    qemu_set_fd_handler(s->fd, on ? usb_bt_hci_read : NULL, NULL, s);
}

static void bt_queue_push(USBBtHciState *s, BtQueue *q, USBEndpoint *ep,
                          const uint8_t *data, size_t len)
{
    BtPacket *pkt = g_malloc(sizeof(*pkt) + len);

    pkt->len = len;
    pkt->off = 0;
    memcpy(pkt->data, data, len);
    QSIMPLEQ_INSERT_TAIL(&q->head, pkt, next);
    if (q->count++ == 0) {
        usb_wakeup(ep, 0);
    }
    if (q->count >= BT_QUEUE_MAX) {
        usb_bt_hci_set_reading(s, false);
    }
}

/* the guest's IN transfer takes what it can of the head packet; a packet
 * longer than the transfer goes on in the next one */
static void bt_queue_pop(USBBtHciState *s, BtQueue *q, USBPacket *p)
{
    BtPacket *pkt = QSIMPLEQ_FIRST(&q->head);
    size_t n;

    if (!pkt) {
        p->status = USB_RET_NAK;
        return;
    }
    n = MIN(pkt->len - pkt->off, p->iov.size);
    usb_packet_copy(p, pkt->data + pkt->off, n);
    pkt->off += n;
    if (pkt->off == pkt->len) {
        QSIMPLEQ_REMOVE_HEAD(&q->head, next);
        g_free(pkt);
        q->count--;
        if (s->evt.count < BT_QUEUE_MAX / 2 &&
            s->acl.count < BT_QUEUE_MAX / 2) {
            usb_bt_hci_set_reading(s, true);
        }
    }
}

static void usb_bt_hci_send(USBBtHciState *s, uint8_t type,
                            const uint8_t *data, size_t len)
{
    struct iovec iov[2] = {
        { .iov_base = &type, .iov_len = 1 },
        { .iov_base = (void *)data, .iov_len = len },
    };
    ssize_t ret;

    if (s->fd < 0) {
        return;
    }
    if (s->usbfs) {
        usbfs_send(s, type, data, len);
        return;
    }
    ret = RETRY_ON_EINTR(writev(s->fd, iov, 2));
    if (ret < 0) {
        warn_report_once("usb-bt-hci: write to hci%u failed: %s",
                         s->hci, strerror(errno));
    }
}

/* the completion of a command this put on the wire: it completes that, not
 * anything the guest sent, and the guest must not see it */
static bool usb_bt_hci_adv_completion(USBBtHciState *s, const uint8_t *evt,
                                      size_t len)
{
    uint16_t opcode;
    uint8_t status;
    size_t at;

    if (!mtk_adv_consume_event(&s->mtk_adv, evt, len)) {
        return false;
    }
    opcode = evt[3] | evt[4] << 8;
    /* Command Status keeps its status first, before the opcode; Command
     * Complete keeps the status after the opcode */
    at = evt[0] == 0x0f ? 2 : 5;
    status = len > at ? evt[at] : 0;
    trace_usb_bt_hci_mtk_adv_swallow(opcode, status);
    if (status) {
        warn_report_once("usb-bt-hci: the adapter refused a replayed "
                         "advertising address: status 0x%02x", status);
    }
    return true;
}

static void usb_bt_hci_read(void *opaque)
{
    USBBtHciState *s = opaque;
    ssize_t len;

    len = RETRY_ON_EINTR(read(s->fd, s->rx, 1 + HCI_ACL_MAX));
    if (len < 0) {
        if (errno != EAGAIN && errno != EWOULDBLOCK) {
            error_report("usb-bt-hci: read from hci%u failed: %s; "
                         "the controller is gone", s->hci, strerror(errno));
            usb_bt_hci_set_reading(s, false);
        }
        return;
    }
    if (len == 0) {
        error_report("usb-bt-hci: hci%u closed", s->hci);
        usb_bt_hci_set_reading(s, false);
        return;
    }
    if (!s->dev.attached || s->dev.configuration == 0) {
        return;
    }

    switch (s->rx[0]) {
    case HCI_EVENT_PKT:
        if (usb_bt_hci_adv_completion(s, s->rx + 1, len - 1)) {
            break;
        }
        if (len >= 1 + HCI_EVENT_HDR_SIZE) {
            trace_usb_bt_hci_event(s->rx[1], len - 1);
        }
        bt_queue_push(s, &s->evt, s->ep_evt, s->rx + 1, len - 1);
        break;
    case HCI_ACLDATA_PKT:
        trace_usb_bt_hci_acl_in(len - 1);
        bt_queue_push(s, &s->acl, s->ep_acl, s->rx + 1, len - 1);
        break;
    default:
        trace_usb_bt_hci_dropped(s->rx[0], len - 1);
        break;
    }
}

static void usb_bt_hci_acl_out(USBBtHciState *s, USBPacket *p)
{
    size_t size = p->iov.size;

    if (s->acl_out_len + size > HCI_ACL_MAX) {
        warn_report_once("usb-bt-hci: ACL from the guest overran a packet; "
                         "dropped");
        s->acl_out_len = 0;
        p->status = USB_RET_STALL;
        return;
    }
    usb_packet_copy(p, s->acl_out + s->acl_out_len, size);
    s->acl_out_len += size;

    for (;;) {
        size_t whole;

        if (s->acl_out_len < HCI_ACL_HDR_SIZE) {
            return;
        }
        whole = HCI_ACL_HDR_SIZE + lduw_le_p(s->acl_out + 2);
        if (s->acl_out_len < whole) {
            return;
        }
        trace_usb_bt_hci_acl_out(whole);
        usb_bt_hci_send(s, HCI_ACLDATA_PKT, s->acl_out, whole);
        s->acl_out_len -= whole;
        memmove(s->acl_out, s->acl_out + whole, s->acl_out_len);
    }
}

static void usb_bt_hci_handle_reset(USBDevice *dev)
{
    USBBtHciState *s = USB_BT_HCI(dev);

    bt_queue_clear(&s->evt);
    bt_queue_clear(&s->acl);
    s->acl_out_len = 0;
    s->wmt_replies = 0;
    mtk_adv_reset(&s->mtk_adv);
    /* what came in of a packet from the adapter before is not the new
     * guest's */
    s->evt_in_len = 0;
    s->acl_in_len = 0;
    usb_bt_hci_set_reading(s, true);
    if (s->usbfs) {
        /* already reading or not, the adapter's transfers that wait (on a
         * suspended host, after failures) go again now */
        usbfs_restart(s);
    }
}

static void usb_bt_hci_handle_control(USBDevice *dev, USBPacket *p,
                                      int request, int value, int index,
                                      int length, uint8_t *data)
{
    USBBtHciState *s = USB_BT_HCI(dev);
    int ret;

    ret = usb_desc_handle_control(dev, p, request, value, index, length,
                                  data);
    if (ret >= 0) {
        return;
    }

    switch (request) {
    case ClassDeviceOutRequest | 0:
    case ClassInterfaceOutRequest | 0: {
        MtkAdvReplay replay[MTK_ADV_MAX_SETS];
        size_t n, i;

        /* an HCI command */
        if (length >= 3) {
            trace_usb_bt_hci_command(lduw_le_p(data), length);
        }
        mtk_adv_note_command(&s->mtk_adv, data, length);
        /* an enable for a set whose address the firmware refused when the
         * guest sent it takes that address, the guest's own command, on
         * the wire just before the enable that needs it: the host takes
         * commands in order, and the enable's parameters are on the
         * controller by now */
        n = mtk_adv_replay_for(&s->mtk_adv, data, length, replay,
                               ARRAY_SIZE(replay));
        for (i = 0; i < n; i++) {
            if (!mtk_adv_inject_sent(&s->mtk_adv, &replay[i])) {
                warn_report_once("usb-bt-hci: too many replayed advertising "
                                 "addresses await their completions; this "
                                 "enable goes without its address");
                continue;
            }
            trace_usb_bt_hci_mtk_adv_replay(replay[i].handle,
                                            replay[i].len);
            usb_bt_hci_send(s, HCI_COMMAND_PKT, replay[i].cmd,
                            replay[i].len);
        }
        usb_bt_hci_send(s, HCI_COMMAND_PKT, data, length);
        break;
    }
    case VendorDeviceRequest | MTK_REQ_REG_READ: {
        uint32_t reg = (uint32_t)value << 16 | index;
        size_t i;

        for (i = 0; i < ARRAY_SIZE(mtk_regs); i++) {
            if (mtk_regs[i].reg == reg && length >= 4) {
                stl_le_p(data, mtk_regs[i].value);
                p->actual_length = 4;
                trace_usb_bt_hci_mtk_reg_read(reg, mtk_regs[i].value);
                return;
            }
        }
        goto unknown;
    }
    case ClassDeviceOutRequest | MTK_REQ_WMT:
        /* 6f fc <plen> <dir> <op> <dlen:2> <flag> <payload> */
        if (length < 5 || lduw_le_p(data) != MTK_WMT_OPCODE) {
            goto unknown;
        }
        trace_usb_bt_hci_wmt(data[4], length > 8 ? data[8] : -1);
        if (s->wmt_replies < MTK_WMT_REPLIES) {
            s->wmt_reply[s->wmt_replies++] = data[4];
        }
        break;
    case VendorDeviceRequest | MTK_REQ_WMT: {
        uint8_t evt[] = { 0xe4, 0x05, 0x02, 0x00, 0x01, 0x00, 0x00 };

        if (s->wmt_replies == 0) {
            /* nothing yet: the guest reads again */
            p->actual_length = 0;
            break;
        }
        evt[3] = s->wmt_reply[0];
        s->wmt_replies--;
        memmove(s->wmt_reply, s->wmt_reply + 1, s->wmt_replies);
        memcpy(data, evt, MIN(length, sizeof(evt)));
        p->actual_length = MIN(length, sizeof(evt));
        break;
    }
    case MTK_UHW_WRITE << 8 | MTK_REQ_UHW_WRITE:
        /* the chip is the host's: its registers are not the guest's to set */
        trace_usb_bt_hci_mtk_uhw_write((uint32_t)value << 16 | index,
                                       length >= 4 ? ldl_le_p(data) : 0);
        break;
    case InterfaceRequest | USB_REQ_GET_STATUS:
    case EndpointRequest | USB_REQ_GET_STATUS:
        data[0] = 0;
        data[1] = 0;
        p->actual_length = 2;
        break;
    case EndpointOutRequest | USB_REQ_CLEAR_FEATURE:
        break;
    default:
    unknown:
        trace_usb_bt_hci_unknown_control(request, value, index, length);
        if (s->unknown_logged < 32) {
            s->unknown_logged++;
            warn_report("usb-bt-hci: stalled request type 0x%02x "
                        "request 0x%02x value 0x%04x index 0x%04x "
                        "length %d", request >> 8, request & 0xff, value,
                        index, length);
        }
        p->status = USB_RET_STALL;
        break;
    }
}

static void usb_bt_hci_handle_data(USBDevice *dev, USBPacket *p)
{
    USBBtHciState *s = USB_BT_HCI(dev);

    switch (p->ep->nr) {
    case EP_EVT:
        if (p->pid != USB_TOKEN_IN) {
            goto stall;
        }
        bt_queue_pop(s, &s->evt, p);
        return;
    case EP_ACL:
        if (p->pid == USB_TOKEN_IN) {
            bt_queue_pop(s, &s->acl, p);
        } else {
            usb_bt_hci_acl_out(s, p);
        }
        return;
    case EP_SCO:
        /* no SCO: IN answers empty, OUT is taken and dropped */
        if (p->pid == USB_TOKEN_OUT) {
            p->actual_length = p->iov.size;
        }
        return;
    case EP_MTK:
        if (p->pid == USB_TOKEN_IN) {
            p->status = USB_RET_NAK;
        } else {
            trace_usb_bt_hci_mtk_out(p->iov.size);
            p->actual_length = p->iov.size;
        }
        return;
    }
stall:
    p->status = USB_RET_STALL;
}


/*
 * The usbfs backend. The adapter's HCI is the guest's as USB carries it:
 * commands in class requests on EP0, events on its interrupt IN endpoint,
 * ACL on its bulk endpoints. An event comes in pieces of the interrupt
 * endpoint's packet size, and ACL as a stream that a transfer can end in
 * the middle of, so both are put back together by their headers before
 * they are queued for the guest, as btusb does.
 */

static void usbfs_deliver(USBBtHciState *s, bool evt, const uint8_t *pkt,
                          size_t len)
{
    if (!s->dev.attached || s->dev.configuration == 0) {
        return;
    }
    if (evt) {
        if (usb_bt_hci_adv_completion(s, pkt, len)) {
            return;
        }
        trace_usb_bt_hci_event(pkt[0], len);
        bt_queue_push(s, &s->evt, s->ep_evt, pkt, len);
    } else {
        trace_usb_bt_hci_acl_in(len);
        bt_queue_push(s, &s->acl, s->ep_acl, pkt, len);
    }
}

static void usbfs_gather(USBBtHciState *s, bool evt, const uint8_t *data,
                         size_t n)
{
    uint8_t *buf = evt ? s->evt_in : s->acl_in;
    size_t *len = evt ? &s->evt_in_len : &s->acl_in_len;
    size_t hdr = evt ? HCI_EVENT_HDR_SIZE : HCI_ACL_HDR_SIZE;

    while (n) {
        size_t whole = *len < hdr ? hdr :
            hdr + (evt ? buf[1] : lduw_le_p(buf + 2));
        size_t take = MIN(n, whole - *len);

        memcpy(buf + *len, data, take);
        *len += take;
        data += take;
        n -= take;
        if (*len >= hdr &&
            *len == hdr + (evt ? buf[1] : lduw_le_p(buf + 2))) {
            usbfs_deliver(s, evt, buf, *len);
            *len = 0;
        }
    }
}

static void usbfs_gone(USBBtHciState *s, int err)
{
    if (s->usbfs_gone) {
        return;
    }
    s->usbfs_gone = true;
    qemu_set_fd_handler(s->fd, NULL, NULL, NULL);
    timer_del(s->retry);
    error_report("usb-bt-hci: the host's Bluetooth adapter is gone (%s); "
                 "the guest's controller no longer answers", strerror(err));
}

static void usbfs_retry_later(USBBtHciState *s)
{
    if (!s->usbfs_gone && !timer_pending(s->retry)) {
        trace_usb_bt_hci_usbfs_retry(s->retry_ms);
        timer_mod(s->retry,
                  qemu_clock_get_ms(QEMU_CLOCK_REALTIME) + s->retry_ms);
    }
}

/* 0 when the transfer is in flight, or -errno */
static int usbfs_submit(USBBtHciState *s, BtUrb *u)
{
    if (s->usbfs_gone) {
        return -ENODEV;
    }
    if (u->busy) {
        return 0;
    }
    u->urb.status = 0;
    u->urb.actual_length = 0;
    if (ioctl(s->fd, USBDEVFS_SUBMITURB, &u->urb) < 0) {
        int err = errno;

        if (err == ENODEV) {
            usbfs_gone(s, err);
        } else if (err == ESHUTDOWN || err == EHOSTUNREACH) {
            /* what a suspending or suspended host answers: the adapter is
             * there again when it wakes, so the transfer is tried again
             * later rather than given up on, as nothing else would */
            usbfs_retry_later(s);
        } else {
            warn_report_once("usb-bt-hci: a transfer to the host's adapter "
                             "failed: %s", strerror(err));
        }
        return -err;
    }
    u->busy = true;
    return 0;
}

static BtUrb *usbfs_urb_new(USBBtHciState *s, int kind, uint8_t type,
                            uint8_t ep, size_t size)
{
    BtUrb *u = g_new0(BtUrb, 1);

    u->s = s;
    u->kind = kind;
    u->buf = g_malloc(size);
    u->urb.type = type;
    u->urb.endpoint = ep;
    u->urb.buffer = u->buf;
    u->urb.buffer_length = size;
    u->urb.usercontext = u;
    return u;
}

static void usbfs_urb_free(BtUrb *u)
{
    if (u) {
        g_free(u->buf);
        g_free(u);
    }
}

static void usbfs_resume(USBBtHciState *s)
{
    unsigned i;

    usbfs_submit(s, s->evt_urb);
    for (i = 0; i < BT_USBFS_ACL_URBS; i++) {
        usbfs_submit(s, s->acl_urbs[i]);
    }
}

/* the guest's transfers that wait go, in order, as far as the host takes
 * them */
static void usbfs_send_waiting(USBBtHciState *s)
{
    BtUrb *u;

    while ((u = QSIMPLEQ_FIRST(&s->out_wait))) {
        int ret = usbfs_submit(s, u);

        if (ret == -ESHUTDOWN || ret == -EHOSTUNREACH) {
            return;
        }
        QSIMPLEQ_REMOVE_HEAD(&s->out_wait, wait);
        s->out_waiting--;
        if (ret < 0) {
            usbfs_urb_free(u);
        } else {
            QLIST_INSERT_HEAD(&s->out_urbs, u, next);
        }
    }
}

/* everything that waits goes again: at the retry timer, and at the guest's
 * reset */
static void usbfs_restart(USBBtHciState *s)
{
    if (s->fd < 0 || s->usbfs_gone) {
        return;
    }
    usbfs_send_waiting(s);
    if (s->reading) {
        usbfs_resume(s);
    }
}

static void usbfs_retry(void *opaque)
{
    USBBtHciState *s = opaque;
    bool failing = false;
    unsigned i;

    s->retry_ms = MIN(s->retry_ms * 2, BT_USBFS_RETRY_MAX_MS);
    usbfs_restart(s);
    for (i = 0; i < BT_USBFS_ACL_URBS; i++) {
        failing |= s->acl_urbs[i]->errors >= BT_USBFS_URB_ERRORS;
    }
    failing |= s->evt_urb->errors >= BT_USBFS_URB_ERRORS;
    /* the host took everything, and nothing is failing: the next wait
     * starts short again */
    if (!timer_pending(s->retry) && !failing) {
        s->retry_ms = BT_USBFS_RETRY_MIN_MS;
    }
}

static void usbfs_send(USBBtHciState *s, uint8_t type, const uint8_t *data,
                       size_t len)
{
    BtUrb *u;

    if (s->usbfs_gone) {
        return;
    }
    switch (type) {
    case HCI_COMMAND_PKT:
        /* the setup packet first: a class request to the device */
        u = usbfs_urb_new(s, BT_URB_OUT, USBDEVFS_URB_TYPE_CONTROL, 0,
                          8 + len);
        u->buf[0] = USB_DIR_OUT | USB_TYPE_CLASS | USB_RECIP_DEVICE;
        u->buf[1] = 0;
        stw_le_p(u->buf + 2, 0);
        stw_le_p(u->buf + 4, 0);
        stw_le_p(u->buf + 6, len);
        memcpy(u->buf + 8, data, len);
        break;
    case HCI_ACLDATA_PKT:
        u = usbfs_urb_new(s, BT_URB_OUT, USBDEVFS_URB_TYPE_BULK,
                          s->ep_bulk_out, len);
        memcpy(u->buf, data, len);
        break;
    default:
        return;
    }
    /* behind the transfers that wait, if any: commands go in order */
    if (QSIMPLEQ_EMPTY(&s->out_wait)) {
        int ret = usbfs_submit(s, u);

        if (ret == 0) {
            QLIST_INSERT_HEAD(&s->out_urbs, u, next);
            return;
        }
        if (ret != -ESHUTDOWN && ret != -EHOSTUNREACH) {
            usbfs_urb_free(u);
            return;
        }
    }
    if (s->out_waiting >= BT_USBFS_OUT_WAIT) {
        warn_report_once("usb-bt-hci: the host's adapter took nothing for "
                         "too long; the guest's transfers are dropped");
        usbfs_urb_free(u);
        return;
    }
    QSIMPLEQ_INSERT_TAIL(&s->out_wait, u, wait);
    s->out_waiting++;
    usbfs_retry_later(s);
}

static void usbfs_reap(void *opaque)
{
    USBBtHciState *s = opaque;

    while (!s->usbfs_gone) {
        struct usbdevfs_urb *urb;
        BtUrb *u;

        if (ioctl(s->fd, USBDEVFS_REAPURBNDELAY, &urb) < 0) {
            if (errno != EAGAIN && errno != EINTR) {
                usbfs_gone(s, errno);
            }
            return;
        }
        bool ok;

        u = urb->usercontext;
        u->busy = false;
        ok = urb->status == 0 || urb->status == -EREMOTEIO;
        if (urb->status == -ENODEV) {
            usbfs_gone(s, -urb->status);
        } else if (!ok) {
            /* -ESHUTDOWN and -EHOSTUNREACH cancel a transfer when the host
             * suspends; the adapter comes back with it, so the transfer waits
             * to be resubmitted below rather than ending the device's life. */
            trace_usb_bt_hci_usbfs_urb_error(urb->endpoint, urb->status);
        }
        if (u->kind == BT_URB_OUT) {
            QLIST_REMOVE(u, next);
            usbfs_urb_free(u);
            continue;
        }
        if (ok) {
            u->errors = 0;
            s->retry_ms = BT_USBFS_RETRY_MIN_MS;
            usbfs_gather(s, u->kind == BT_URB_EVT, u->buf,
                         urb->actual_length);
        } else {
            /* what was lost broke the stream: what came in of a packet so
             * far is dropped, and the next transfer starts a new one */
            if (u->kind == BT_URB_EVT) {
                s->evt_in_len = 0;
            } else {
                s->acl_in_len = 0;
            }
            if (++u->errors >= BT_USBFS_URB_ERRORS) {
                /* failing again and again: tried again later, not now */
                usbfs_retry_later(s);
                continue;
            }
        }
        /* while the guest's queues are full, the transfer waits */
        if (s->reading) {
            usbfs_submit(s, u);
        }
    }
}

/*
 * The adapter's interface 0, its HCI: its interrupt IN, bulk IN and bulk OUT
 * endpoints, from the descriptors usbfs reads back, device's then active
 * configuration's.
 */
static bool usbfs_parse(USBBtHciState *s, Error **errp)
{
    uint8_t d[4096];
    ssize_t n = pread(s->fd, d, sizeof(d), 0);
    ssize_t i;
    bool hci = false;

    if (n < 18 + 9) {
        error_setg(errp, "usb-bt-hci: cannot read the adapter's descriptors");
        return false;
    }
    s->usbfs_ifaces = MIN(d[18 + 4], BT_USBFS_IFACES);
    for (i = 18; i + 2 <= n && d[i] >= 2 && i + d[i] <= n; i += d[i]) {
        const uint8_t *desc = d + i;

        if (desc[1] == USB_DT_INTERFACE && desc[0] >= 9) {
            hci = desc[2] == 0 && desc[3] == 0;
            if (hci && desc[5] != USB_CLASS_WIRELESS_CONTROLLER) {
                error_setg(errp, "usb-bt-hci: the USB device is not a "
                           "Bluetooth adapter (its interface 0 is of class "
                           "0x%02x)", desc[5]);
                return false;
            }
        } else if (hci && desc[1] == USB_DT_ENDPOINT && desc[0] >= 7) {
            uint8_t addr = desc[2], xfer = desc[3] & 3;

            if (xfer == USB_ENDPOINT_XFER_INT && (addr & USB_DIR_IN)) {
                s->ep_int_in = addr;
                s->int_mps = lduw_le_p(desc + 4) & 0x7ff;
            } else if (xfer == USB_ENDPOINT_XFER_BULK && (addr & USB_DIR_IN)) {
                s->ep_bulk_in = addr;
            } else if (xfer == USB_ENDPOINT_XFER_BULK) {
                s->ep_bulk_out = addr;
            }
        }
    }
    if (!s->ep_int_in || !s->ep_bulk_in || !s->ep_bulk_out || !s->int_mps) {
        error_setg(errp, "usb-bt-hci: the adapter's interface 0 lacks HCI's "
                   "endpoints");
        return false;
    }
    return true;
}

/* gives the adapter's interfaces back to the host's driver */
static void usbfs_give_back(USBBtHciState *s, unsigned ifaces)
{
    unsigned i;

    for (i = 0; i < ifaces; i++) {
        ioctl(s->fd, USBDEVFS_RELEASEINTERFACE, &i);
    }
    /* btusb, bound to interface 0, takes the others itself: they answer
     * busy, which is fine */
    for (i = 0; i < ifaces; i++) {
        struct usbdevfs_ioctl io = {
            .ifno = i,
            .ioctl_code = USBDEVFS_CONNECT,
        };
        ioctl(s->fd, USBDEVFS_IOCTL, &io);
    }
}

static bool usbfs_open(USBBtHciState *s, Error **errp)
{
    unsigned i;

    if (!usbfs_parse(s, errp)) {
        return false;
    }
    for (i = 0; i < s->usbfs_ifaces; i++) {
        struct usbdevfs_ioctl io = {
            .ifno = i,
            .ioctl_code = USBDEVFS_DISCONNECT,
        };

        if (ioctl(s->fd, USBDEVFS_IOCTL, &io) < 0 && errno != ENODATA) {
            error_setg_errno(errp, errno, "usb-bt-hci: cannot take the "
                             "adapter's interface %u from its driver", i);
            usbfs_give_back(s, i);
            return false;
        }
        if (ioctl(s->fd, USBDEVFS_CLAIMINTERFACE, &i) < 0) {
            error_setg_errno(errp, errno, "usb-bt-hci: cannot claim the "
                             "adapter's interface %u", i);
            usbfs_give_back(s, i + 1);
            return false;
        }
    }
    trace_usb_bt_hci_usbfs_open(s->usbfs_ifaces, s->ep_int_in,
                                s->ep_bulk_in, s->ep_bulk_out);

    s->acl_in = g_malloc(HCI_ACL_MAX);
    s->evt_urb = usbfs_urb_new(s, BT_URB_EVT, USBDEVFS_URB_TYPE_INTERRUPT,
                               s->ep_int_in, s->int_mps);
    for (i = 0; i < BT_USBFS_ACL_URBS; i++) {
        s->acl_urbs[i] = usbfs_urb_new(s, BT_URB_ACL, USBDEVFS_URB_TYPE_BULK,
                                       s->ep_bulk_in, BT_USBFS_ACL_SIZE);
    }
    s->retry = timer_new_ms(QEMU_CLOCK_REALTIME, usbfs_retry, s);
    s->retry_ms = BT_USBFS_RETRY_MIN_MS;
    qemu_set_fd_handler(s->fd, usbfs_reap, usbfs_reap, s);
    return true;
}

/* ends the transfers in flight and gives the adapter back; at the device's
 * end, and at QEMU's exit, which ends no device */
static void usbfs_close(USBBtHciState *s)
{
    BtUrb *u, *tmp;
    unsigned i, waits;
    bool busy;

    if (s->fd < 0) {
        return;
    }
    qemu_set_fd_handler(s->fd, NULL, NULL, NULL);
    timer_free(s->retry);
    s->retry = NULL;
    s->reading = false;
    if (!s->usbfs_gone) {
        busy = s->evt_urb->busy;
        for (i = 0; i < BT_USBFS_ACL_URBS; i++) {
            busy |= s->acl_urbs[i]->busy;
        }
        busy |= !QLIST_EMPTY(&s->out_urbs);
        if (s->evt_urb->busy) {
            ioctl(s->fd, USBDEVFS_DISCARDURB, &s->evt_urb->urb);
        }
        for (i = 0; i < BT_USBFS_ACL_URBS; i++) {
            if (s->acl_urbs[i]->busy) {
                ioctl(s->fd, USBDEVFS_DISCARDURB, &s->acl_urbs[i]->urb);
            }
        }
        QLIST_FOREACH(u, &s->out_urbs, next) {
            ioctl(s->fd, USBDEVFS_DISCARDURB, &u->urb);
        }
        /* discarded transfers come back at once; a second at most */
        for (waits = 0; busy && waits < 100; waits++) {
            struct usbdevfs_urb *urb;

            while (ioctl(s->fd, USBDEVFS_REAPURBNDELAY, &urb) == 0) {
                ((BtUrb *)urb->usercontext)->busy = false;
            }
            busy = s->evt_urb->busy;
            for (i = 0; i < BT_USBFS_ACL_URBS; i++) {
                busy |= s->acl_urbs[i]->busy;
            }
            QLIST_FOREACH(u, &s->out_urbs, next) {
                busy |= u->busy;
            }
            if (busy) {
                g_usleep(10 * 1000);
            }
        }
        usbfs_give_back(s, s->usbfs_ifaces);
        trace_usb_bt_hci_usbfs_release();
    }
    close(s->fd);
    s->fd = -1;
    /* a transfer still in flight here would be written to after its free:
     * its file is closed, which ends it first */
    QLIST_FOREACH_SAFE(u, &s->out_urbs, next, tmp) {
        QLIST_REMOVE(u, next);
        usbfs_urb_free(u);
    }
    while ((u = QSIMPLEQ_FIRST(&s->out_wait))) {
        QSIMPLEQ_REMOVE_HEAD(&s->out_wait, wait);
        usbfs_urb_free(u);
    }
    s->out_waiting = 0;
    usbfs_urb_free(s->evt_urb);
    s->evt_urb = NULL;
    for (i = 0; i < BT_USBFS_ACL_URBS; i++) {
        usbfs_urb_free(s->acl_urbs[i]);
        s->acl_urbs[i] = NULL;
    }
    g_free(s->acl_in);
    s->acl_in = NULL;
}

static void usbfs_exit(Notifier *n, void *data)
{
    usbfs_close(container_of(n, USBBtHciState, exit));
}

static int usbfs_fd(USBBtHciState *s, Error **errp)
{
    int fd;

    if (s->usbfs_name[0] == '/') {
        fd = qemu_open(s->usbfs_name, O_RDWR, errp);
    } else {
        fd = monitor_fd_param(monitor_cur(), s->usbfs_name, errp);
    }
    return fd;
}

static int usb_bt_hci_open(USBBtHciState *s, Error **errp)
{
    struct sockaddr_hci addr = {
        .hci_family  = AF_BLUETOOTH,
        .hci_dev     = s->hci,
        .hci_channel = HCI_CHANNEL_USER,
    };
    int fd, tries;

    fd = socket(AF_BLUETOOTH, SOCK_RAW | SOCK_CLOEXEC, BTPROTO_HCI);
    if (fd < 0) {
        error_setg_errno(errp, errno, "usb-bt-hci: no HCI socket");
        return -1;
    }
    /* the user channel binds only to a controller that is down; the host's
     * stack can bring it back up between the two, so try a few times */
    for (tries = 0; tries < 10; tries++) {
        if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0) {
            return fd;
        }
        if (errno != EBUSY && errno != EALREADY) {
            break;
        }
        if (ioctl(fd, HCIDEVDOWN, (int)s->hci) < 0 && errno != EALREADY) {
            break;
        }
        g_usleep(100 * 1000);
    }
    error_setg_errno(errp, errno,
                     "usb-bt-hci: cannot take hci%u's user channel%s",
                     s->hci, errno == EPERM ?
                     " (it needs CAP_NET_ADMIN: give QEMU an open one with "
                     "fd=)" : "");
    close(fd);
    return -1;
}

static void usb_bt_hci_realize(USBDevice *dev, Error **errp)
{
    USBBtHciState *s = USB_BT_HCI(dev);

    if (s->usbfs_name && (s->fd_name || s->hci)) {
        error_setg(errp, "usb-bt-hci: usbfs= takes neither hci= nor fd=");
        return;
    }
    if (s->usbfs_name) {
        s->fd = usbfs_fd(s, errp);
        if (s->fd < 0) {
            return;
        }
        s->usbfs = true;
        QLIST_INIT(&s->out_urbs);
        QSIMPLEQ_INIT(&s->out_wait);
        if (!usbfs_open(s, errp)) {
            close(s->fd);
            s->fd = -1;
            return;
        }
        s->exit.notify = usbfs_exit;
        qemu_add_exit_notifier(&s->exit);
    } else if (s->fd_name) {
        s->fd = monitor_fd_param(monitor_cur(), s->fd_name, errp);
        if (s->fd < 0) {
            return;
        }
    } else {
        s->fd = usb_bt_hci_open(s, errp);
        if (s->fd < 0) {
            return;
        }
    }
    if (!s->usbfs && !qemu_set_blocking(s->fd, false, errp)) {
        close(s->fd);
        s->fd = -1;
        return;
    }

    usb_desc_init(dev);
    QSIMPLEQ_INIT(&s->evt.head);
    QSIMPLEQ_INIT(&s->acl.head);
    s->rx = g_malloc(1 + HCI_ACL_MAX);
    s->acl_out = g_malloc(HCI_ACL_MAX);
    s->ep_evt = usb_ep_get(dev, USB_TOKEN_IN, EP_EVT);
    s->ep_acl = usb_ep_get(dev, USB_TOKEN_IN, EP_ACL);
    usb_bt_hci_set_reading(s, true);
}

static void usb_bt_hci_unrealize(USBDevice *dev)
{
    USBBtHciState *s = USB_BT_HCI(dev);

    usb_bt_hci_set_reading(s, false);
    if (s->usbfs) {
        qemu_remove_exit_notifier(&s->exit);
        usbfs_close(s);
    } else if (s->fd >= 0) {
        /* the host's stack gets the controller back */
        close(s->fd);
        s->fd = -1;
    }
    bt_queue_clear(&s->evt);
    bt_queue_clear(&s->acl);
    g_free(s->rx);
    g_free(s->acl_out);
}

static void usb_bt_hci_instance_init(Object *obj)
{
    USB_BT_HCI(obj)->fd = -1;
}

static const VMStateDescription vmstate_usb_bt_hci = {
    .name = "usb-bt-hci",
    .unmigratable = 1,
};

static const Property usb_bt_hci_properties[] = {
    DEFINE_PROP_UINT32("hci", USBBtHciState, hci, 0),
    DEFINE_PROP_STRING("fd", USBBtHciState, fd_name),
    DEFINE_PROP_STRING("usbfs", USBBtHciState, usbfs_name),
};

static void usb_bt_hci_class_init(ObjectClass *klass, const void *data)
{
    DeviceClass *dc = DEVICE_CLASS(klass);
    USBDeviceClass *uc = USB_DEVICE_CLASS(klass);

    uc->realize        = usb_bt_hci_realize;
    uc->unrealize      = usb_bt_hci_unrealize;
    uc->product_desc   = "USB Bluetooth on a host controller";
    uc->usb_desc       = &desc_bt_hci;
    uc->handle_attach  = usb_desc_attach;
    uc->handle_reset   = usb_bt_hci_handle_reset;
    uc->handle_control = usb_bt_hci_handle_control;
    uc->handle_data    = usb_bt_hci_handle_data;
    dc->vmsd = &vmstate_usb_bt_hci;
    dc->desc = "USB Bluetooth controller on a host's USB Bluetooth adapter "
               "(usbfs=) or HCI user channel (hci=, fd=)";
    device_class_set_props(dc, usb_bt_hci_properties);
    set_bit(DEVICE_CATEGORY_NETWORK, dc->categories);
}

static const TypeInfo usb_bt_hci_info = {
    .name          = TYPE_USB_BT_HCI,
    .parent        = TYPE_USB_DEVICE,
    .instance_size = sizeof(USBBtHciState),
    .instance_init = usb_bt_hci_instance_init,
    .class_init    = usb_bt_hci_class_init,
};

static void usb_bt_hci_register_types(void)
{
    type_register_static(&usb_bt_hci_info);
}

type_init(usb_bt_hci_register_types)

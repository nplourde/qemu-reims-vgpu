/*
 * usb-bt-hci: a USB Bluetooth controller backed by a host controller
 *
 * The guest sees a USB Bluetooth dongle; its HCI traffic goes to a host
 * controller through Linux's HCI user channel (HCI_CHANNEL_USER), which
 * gives this device the controller alone while it holds the socket and
 * hands it back to the host's stack when it closes it. The host's driver
 * (btusb, with its vendor setup: firmware and all) keeps the hardware: the
 * guest's resets, SET_INTERFACE requests and vendor requests never reach
 * it. Commands come on EP0 (class requests), events go out on EP1 IN,
 * ACL data on EP2. SCO over the isochronous interface is not carried: its
 * endpoints answer empty.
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
#include "qapi/error.h"
#include "qemu/error-report.h"
#include "qemu/main-loop.h"
#include "qemu/module.h"
#include "qemu/queue.h"
#include "qemu/sockets.h"
#include "hw/core/qdev-properties.h"
#include "hw/usb/usb.h"
#include "migration/vmstate.h"
#include "monitor/monitor.h"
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
#define HCI_ACL_HDR_SIZE    4
#define HCI_ACL_MAX         (HCI_ACL_HDR_SIZE + 0xffff)

/* packets queued toward the guest, per queue, before the socket is no
 * longer read */
#define BT_QUEUE_MAX     256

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

struct USBBtHciState {
    USBDevice dev;

    /* properties */
    uint32_t hci;
    char *fd_name;

    int fd;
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
};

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
    ret = RETRY_ON_EINTR(writev(s->fd, iov, 2));
    if (ret < 0) {
        warn_report_once("usb-bt-hci: write to hci%u failed: %s",
                         s->hci, strerror(errno));
    }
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
    usb_bt_hci_set_reading(s, true);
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
    case ClassInterfaceOutRequest | 0:
        /* an HCI command */
        if (length >= 3) {
            trace_usb_bt_hci_command(lduw_le_p(data), length);
        }
        usb_bt_hci_send(s, HCI_COMMAND_PKT, data, length);
        break;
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

    if (s->fd_name) {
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
    if (!qemu_set_blocking(s->fd, false, errp)) {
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
    if (s->fd >= 0) {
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
    dc->desc = "USB Bluetooth controller on a host controller's HCI user "
               "channel";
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

/*
 * VMApple paravirtualized USB device port: the message engine.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#ifndef HW_VMAPPLE_VUSB_H
#define HW_VMAPPLE_VUSB_H

#include "chardev/char-fe.h"
#include "hw/core/sysbus.h"
#include "qemu/queue.h"

/*
 * The link to whatever plays the USB host role, over a chardev. This is what
 * keeps QEMU's GPL device model and Apple's restore stack (usbmuxd,
 * idevicerestore, libimobiledevice) in separate processes: neither their
 * licensing nor their bug-for-bug behaviour ends up inside the emulator.
 *
 * A frame is an 8-byte header, little-endian, then its payload:
 *   u8 kind, u8 subtype, u16 endpoint, u32 length, payload[length]
 * The kinds carry the same messages the guest-facing front-ends do, so a bridge
 * cannot tell whether BDIF or the kernel's virtio function is the live one.
 */
#define VUSB_FRAME_REQ   1 /* bridge -> QEMU: subtype is one of VUSB_MSG_* */
#define VUSB_FRAME_RSP   2 /* QEMU -> bridge: subtype is one of VUSB_MSG_* */
#define VUSB_FRAME_STATE 3 /* QEMU -> bridge: subtype 1 online, 0 offline;
                            * payload, when present, is the u32 session counter */
/* Requests carry a subtype of the guest-facing set (below); the link needs one
 * more for itself, because an IN transfer is "no payload but a length" and a
 * stream cannot tell that from a message whose payload happens to be empty. For
 * this subtype the length in the header is how much the host may take and NO
 * payload follows. The guest still sees type 1 with len set and nothing after
 * the header, which is what its own front-end expects. */
/* One more kind, for the host side rather than the USB bus: the bridge knows
 * things about the restore that the emulator cannot see, and the only moment
 * to change a device-tree property the guest's driver is about to read is
 * after the ramdisk has gone in and before the guest's NCM driver starts. For
 * subtype 1 the bridge says "the restore ramdisk has been sent"; QEMU then
 * searches guest memory for the property its NCM data interface wants, which
 * takes tens of seconds and holds the lock while it does (hw/vmapple/
 * vmapple.c). Nothing about this reaches the guest. */
#define VUSB_FRAME_HOST 4

#define VUSB_LINK_REQ_IN 4
#define VUSB_FRAME_HDR 8
#define VUSB_FRAME_MAX (64 * 1024) /* the most a single message may carry; a
                                    * restore's data chunks are far smaller */

#define TYPE_VMAPPLE_VUSB "vmapple-vusb"
OBJECT_DECLARE_SIMPLE_TYPE(VMAppleVUSBState, VMAPPLE_VUSB)

/*
 * A virtual Mac shows itself to the machine that installs it as a USB device:
 * QEMU plays the host. Two transports carry the same messages, and which one is
 * live depends on which code of the guest owns the port:
 *
 *   - channel 0x00100000 of the backdoor interface (bdif), which AVPBooter and
 *     iBoot use, and over which a restore runs;
 *   - virtio device type 0 at PCI 106b:1a01, class 0x0c03fe, which the kernel's
 *     AppleVirtIOUSBDeviceController uses.
 *
 * Requests (host to guest) carry a six-byte header {u32 len, u8 endpoint,
 * u8 type} and a payload:
 *   type 1 (data): on endpoint 0 an eight-byte setup packet followed by the OUT
 *     data stage; on another OUT endpoint, that data; on an IN endpoint (bit 7
 *     set) no payload, and len is how much the host may send;
 *   type 2: bus reset; type 3: pause the endpoint.
 * Responses (guest to host) carry a two-byte header {u8 type, u8 endpoint}:
 *   1 data (IN data, or empty at the end of an OUT transfer or of a control
 *     status stage), 2 stall, 3 abort, 4 reset done, 5 paused.
 * The guest is on the bus from the moment its driver reaches DRIVER_OK, or the
 * moment the boot ROM enables the channel, and off it again at a device reset
 * or when it hands the port to its kernel driver.
 */

#define VMAPPLE_VUSB_DEVICE_TYPE 0x1a01
#define VMAPPLE_VUSB_RING 256

enum {
    VMAPPLE_VUSB_REQ_DATA = 1,
    VMAPPLE_VUSB_REQ_RESET = 2,
    VMAPPLE_VUSB_REQ_PAUSE = 3,
};

enum {
    VMAPPLE_VUSB_RSP_DATA = 1,
    VMAPPLE_VUSB_RSP_STALL = 2,
    VMAPPLE_VUSB_RSP_ABORT = 3,
    VMAPPLE_VUSB_RSP_RESET = 4,
    VMAPPLE_VUSB_RSP_PAUSED = 5,
};

/* An endpoint number with bit 7 set is an IN endpoint. */
#define VMAPPLE_VUSB_EP_IN 0x80

struct VMAppleVUSBState {
    SysBusDevice parent_obj;

    /* Host to guest: queued requests, oldest first. */
    GQueue requests;
    /* Guest to host: queued responses, oldest first. */
    GQueue responses;

    /* The transport the port is currently live on; NULL until one appears. */
    const struct VMAppleVUSBFrontend *frontend;
    /* True while some code of the guest holds the port open. */
    bool online;
    QEMUTimer *ncm_scan;   /* the ramdisk went in: search for a property */
    int ncm_scan_tries;    /* how many more times that search will be tried */
    /* True while the boot ROM's front-end owns it; false once the kernel's
     * driver has taken the port, whose buffers the ROM may no longer touch. */
    bool rom_frontend_on;
    /* True while the kernel's virtio function has reached DRIVER_OK. */
    bool pci_frontend_on;
    /* Bumped on every connect and disconnect: a host-side transfer that was
     * started before a session bump belongs to a guest that is gone. */
    uint32_t session;

    /* The bridge link, when the machine was started with one. Messages cross it
     * in both directions as they are produced; see vusb.c. */
    CharFrontend chr;
    /* Bytes from the bridge that do not yet form a whole frame. */
    GByteArray *rx;
};

/* A front-end: one of the two transports above, as registered with the engine. */
typedef struct VMAppleVUSBFrontend {
    void *opaque;

    /* Hand whatever requests are queued to the guest now, and raise its
     * interrupt. Called with the BQL held, from either side. */
    void (*deliver)(VMAppleVUSBState *d, void *opaque);
} VMAppleVUSBFrontend;

/* The port of this machine, if it has one: bdif looks the device up rather
 * than reaching into the machine's state. */
VMAppleVUSBState *vusb_find(void);

void vusb_attach_frontend(VMAppleVUSBState *d,
                          const VMAppleVUSBFrontend *frontend);

/* A stage of the boot chain connecting (or disconnecting) on this transport.
 * Drops both queues: they belong to whoever was talking before. */
void vusb_set_online(VMAppleVUSBState *d, bool on);

/* The host asking the guest for something. False if nobody is on the bus or
 * the ring is full. Queues the request and lets the live transport take it. */
bool vusb_queue_request(VMAppleVUSBState *d, uint8_t type, uint8_t ep,
                        const uint8_t *data, uint32_t len);

/* A message in one of the two rings. Owned by the engine: a front-end reads it
 * and must not free it or anything in it. */
typedef struct VMAppleVUSBMsg {
    uint8_t type, ep;
    uint32_t len;
    /* NULL for an IN request, where len is how much the host may send. */
    uint8_t *data;
    /* When this was queued, QEMU_CLOCK_REALTIME in ms. A front-end reports how
     * long a request waited for a guest buffer, which is the one question a
     * bridge cannot ask from its own side: an accepted write says the engine
     * took the bytes, not that anyone upstream of the device controller wanted
     * them. */
    int64_t queued_ms;
} VMAppleVUSBMsg;

/* The request the guest should get next, oldest first, or NULL if none is
 * waiting. The pointer stays valid until vusb_drop_request(). */
const VMAppleVUSBMsg *vusb_peek_request(VMAppleVUSBState *d);
/* The request most recently peeked, now consumed. */
void vusb_drop_request(VMAppleVUSBState *d);

/* The guest answering a request. Copies data. */
void vusb_put_response(VMAppleVUSBState *d, uint8_t type, uint8_t ep,
                       const uint8_t *data, uint32_t len);

/* The next response for the host, oldest first; ep 0xff matches any endpoint,
 * and reset responses always match. Copies the payload into buf (up to room),
 * sets *type, and returns how many bytes were copied: 0 means nothing was
 * waiting, and an empty payload (the end of an OUT transfer, a control status
 * stage, a reset done) also returns 0 with *type set. */
uint32_t vusb_next_response(VMAppleVUSBState *d, uint8_t ep, uint8_t *type,
                            uint8_t *resp_ep, uint8_t *buf, uint32_t room);

/* How many requests are waiting to reach the guest: a link uses this to stop
 * reading from its bridge before the ring overflows. */
int vusb_request_count(VMAppleVUSBState *d);

/* How long a request has been waiting for the guest to post a buffer, in ms. */
int64_t vusb_msg_age_ms(const VMAppleVUSBMsg *m);

#endif /* HW_VMAPPLE_VUSB_H */

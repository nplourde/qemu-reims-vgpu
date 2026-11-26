/*
 * VMApple paravirtualized USB device port: the message engine.
 *
 * The guest is the USB device and QEMU plays the host; this object holds the
 * two message queues and the connection state, and is driven by whichever
 * transport is currently live (see the header). It has no MMIO of its own: a
 * front-end registers itself and moves messages in and out.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "qemu/osdep.h"
#include "qemu/main-loop.h"
#include "qemu/bswap.h"
#include "qemu/error-report.h"
#include "qemu/timer.h"
#include "trace.h"
#include "chardev/char-fe.h"
#include "hw/vmapple/vusb.h"
#include "hw/vmapple/vmapple.h"
#include "hw/core/qdev-properties.h"
#include "hw/core/qdev-properties-system.h"
#include "hw/core/sysbus.h"
#include "qapi/error.h"

/* One shot per USB session: scan guest memory once the guest's own device
 * driver has started moving data. See vmapple_ncm_self_configure. */
static bool vusb_scan_for_ncm_property;

static void vusb_msg_free(gpointer p)
{
    VMAppleVUSBMsg *m = p;

    g_free(m->data);
    g_free(m);
}

/* The bridge link, defined below with the rest of that side. */
static void vusb_link_send(VMAppleVUSBState *d, uint8_t kind, uint8_t subtype,
                           uint16_t ep, const uint8_t *payload, uint32_t len);
static void vusb_link_drain(VMAppleVUSBState *d);

/* Whether some stage of the guest holds the port, and which session's transfers
 * are live because of it. */
static void vusb_link_state(VMAppleVUSBState *d)
{
    uint8_t session[4];

    stl_le_p(session, d->session);
    vusb_link_send(d, VUSB_FRAME_STATE, d->online ? 1 : 0, 0, session,
                   sizeof session);
}

VMAppleVUSBState *vusb_find(void)
{
    bool ambiguous = false;
    Object *o = object_resolve_path_type("", TYPE_VMAPPLE_VUSB, &ambiguous);

    if (ambiguous) {
        error_report("more than one %s device", TYPE_VMAPPLE_VUSB);
        return NULL;
    }
    return o ? VMAPPLE_VUSB(o) : NULL;
}

void vusb_attach_frontend(VMAppleVUSBState *d,
                          const VMAppleVUSBFrontend *frontend)
{
    assert(bql_locked());
    d->frontend = frontend;
}

static void vusb_drop_queue(GQueue *q)
{
    while (!g_queue_is_empty(q)) {
        vusb_msg_free(g_queue_pop_head(q));
    }
}

void vusb_set_online(VMAppleVUSBState *d, bool on)
{
    if (on) {
        /* The port is taken, but that is not when the guest's NCM description
         * exists: it composes that later (docs/RESTORE-ATTEMPT.md). Wait for
         * the first completion on an endpoint that is not the control one -
         * the driver only moves data once it has configured something, and the
         * property it read to decide that is in memory by then. */
        vusb_scan_for_ncm_property = true;
    }
    assert(bql_locked());

    /* Coming back on is a new connection too: everything queued before belongs
     * to a stage of the boot chain that no longer exists. */
    d->session++;
    d->online = on;
    vusb_drop_queue(&d->requests);
    vusb_drop_queue(&d->responses);

    trace_vmapple_vusb_online(d->session, on ? "went on" : "went off");

    /* That trace event lands in whichever file -D picked, and it carries no
     * clock. Every question worth asking about this device is of the form "how
     * long after bootx": a restore client gets thirty seconds between naming
     * bootx and giving up, and the moment a ramdisk's own USB driver takes the
     * port is only ever visible here, as a session number. -D does not take
     * QEMU's stderr, so saying it there as well, with the wall clock in it,
     * puts this line and the bridge's trace on one timeline. */
    if (getenv("MBOOT_VUSB_LOG")) {
        struct timeval tv;
        struct tm tm;
        gettimeofday(&tv, NULL);
        localtime_r(&tv.tv_sec, &tm);
        error_report("[%02d:%02d:%02d.%03d] vmapple vusb: session %u guest "
                     "%s the bus", tm.tm_hour, tm.tm_min, tm.tm_sec,
                     (int)tv.tv_usec / 1000, d->session,
                     on ? "took" : "left");
    }

    /* Tell the bridge: a boot stage has taken or released the port, and its
     * session number says which transfers it owns. */
    vusb_link_state(d);
}

bool vusb_queue_request(VMAppleVUSBState *d, uint8_t type, uint8_t ep,
                        const uint8_t *data, uint32_t len)
{
    VMAppleVUSBMsg *m;

    assert(bql_locked());

    if (!d->online || g_queue_get_length(&d->requests) >= VMAPPLE_VUSB_RING) {
        static int64_t last_ms;
        int64_t now = qemu_clock_get_ms(QEMU_CLOCK_REALTIME);
        if (now - last_ms > 2000) {
            warn_report("vusb: REFUSED request type=%u ep=0x%02x len=%u "
                        "(online=%d depth=%d)", type, ep, len, d->online,
                        g_queue_get_length(&d->requests));
            last_ms = now;
        }
        return false;
    }
    if (len) {
        warn_report("vusb: queued OUT-side request type=%u ep=0x%02x len=%u "
                    "depth=%d", type, ep, len,
                    g_queue_get_length(&d->requests) + 1);
    }

    m = g_new0(VMAppleVUSBMsg, 1);
    m->type = type;
    m->ep = ep;
    m->len = len;
    m->queued_ms = qemu_clock_get_ms(QEMU_CLOCK_REALTIME);
    if (len) {
        m->data = g_malloc(len);
        if (data) {
            memcpy(m->data, data, len);
        }
    }
    g_queue_push_tail(&d->requests, m);

    trace_vmapple_vusb_request(type, ep, len);

    if (d->frontend && d->frontend->deliver) {
        d->frontend->deliver(d, d->frontend->opaque);
    }
    return true;
}

const VMAppleVUSBMsg *vusb_peek_request(VMAppleVUSBState *d)
{
    assert(bql_locked());

    return g_queue_peek_head(&d->requests);
}

void vusb_drop_request(VMAppleVUSBState *d)
{
    VMAppleVUSBMsg *m;

    assert(bql_locked());

    m = g_queue_pop_head(&d->requests);
    assert(m);
    vusb_msg_free(m);
}

void vusb_put_response(VMAppleVUSBState *d, uint8_t type, uint8_t ep,
                       const uint8_t *data, uint32_t len)
{
    VMAppleVUSBMsg *m;

    assert(bql_locked());

    if (g_queue_get_length(&d->responses) >= VMAPPLE_VUSB_RING) {
        warn_report("vmapple-vusb: dropping a response from the guest");
        return;
    }

    m = g_new0(VMAppleVUSBMsg, 1);
    m->type = type;
    m->ep = ep;
    m->len = len;
    if (len) {
        m->data = g_malloc(len);
        memcpy(m->data, data, len);
    }
    g_queue_push_tail(&d->responses, m);

    trace_vmapple_vusb_response(type, ep, len);

    if (qemu_chr_fe_backend_connected(&d->chr)) {
        vusb_link_drain(d);
    }
}

uint32_t vusb_next_response(VMAppleVUSBState *d, uint8_t ep, uint8_t *type,
                            uint8_t *resp_ep, uint8_t *buf, uint32_t room)
{
    GList *it;

    assert(bql_locked());

    for (it = d->responses.head; it; it = it->next) {
        VMAppleVUSBMsg *m = it->data;
        uint32_t n;

        /* A reset response means the guest went through a bus reset whatever
         * endpoint the host was waiting on, so it always matches. */
        if (ep != 0xff && m->ep != ep && m->type != VMAPPLE_VUSB_RSP_RESET) {
            continue;
        }

        n = MIN(m->len, room);
        if (n && buf) {
            memcpy(buf, m->data, n);
        }
        if (type) {
            *type = m->type;
        }
        if (resp_ep) {
            *resp_ep = m->ep;
        }
        g_queue_delete_link(&d->responses, it);
        vusb_msg_free(m);
        return n;
    }
    return 0;
}

int vusb_request_count(VMAppleVUSBState *d)
{
    assert(bql_locked());

    return g_queue_get_length(&d->requests);
}

int64_t vusb_msg_age_ms(const VMAppleVUSBMsg *m)
{
    return qemu_clock_get_ms(QEMU_CLOCK_REALTIME) - m->queued_ms;
}

/* ---- the link to whatever plays the USB host role --------------------
 *
 * A restore needs usbmuxd, idevicerestore and libimobiledevice - Apple's own
 * stack, its licensing and its quirks. None of that belongs inside a GPL
 * device model, so the host side of this port lives in another process reached
 * over a chardev, and QEMU only sees frames of the kind described in the
 * header. The same messages move either way, so the bridge cannot tell whether
 * BDIF or the kernel's virtio function carries them.
 */

static void vusb_link_send(VMAppleVUSBState *d, uint8_t kind, uint8_t subtype,
                           uint16_t ep, const uint8_t *payload, uint32_t len)
{
    uint8_t hdr[VUSB_FRAME_HDR] = { kind, subtype };

    if (!qemu_chr_fe_backend_connected(&d->chr)) {
        return;
    }

    stw_le_p(hdr + 2, ep);
    stl_le_p(hdr + 4, len);
    qemu_chr_fe_write_all(&d->chr, hdr, sizeof hdr);
    if (len) {
        qemu_chr_fe_write_all(&d->chr, payload, len);
    }

    trace_vmapple_vusb_link_frame(kind, subtype, ep, len);
}

/* Everything the guest has answered, oldest first. The queue is drained rather
 * than each response being handed over as it is made, so there is one consumer
 * of a response whichever way this grows. */
static void vusb_link_drain(VMAppleVUSBState *d)
{
    g_autofree uint8_t *buf = g_malloc(VUSB_FRAME_MAX);

    for (;;) {
        uint8_t type = 0, ep = 0;
        uint32_t n;

        /* Types are 1..5, so an untouched type means the queue ran dry. An
         * empty payload (the end of an OUT transfer, a status stage, a reset
         * done) is still a message the bridge has to see. */
        n = vusb_next_response(d, 0xff, &type, &ep, buf, VUSB_FRAME_MAX);
        if (!type) {
            return;
        }
        /* The first completion on an endpoint other than the control one is
         * DFU's - endpoint 4, minutes before the restore ramdisk exists at
         * all, which is why testing for that found no property name anywhere
         * in 4 GiB. What matters is the first frame the guest's NCM data
         * interface has filled: an NTB begins with a 16-byte header whose
         * signature sits at one of a few offsets, and seeing one says the
         * driver is up and its description is in memory.
         *
         * That may be later than the driver read the property this looks for.
         * Whether it is a question about start() or about every configuration
         * latch is answered by what happens next: the bridge changes the
         * configuration again afterwards, and a driver that reads on each
         * latch will read the new name then. */
        if (vusb_scan_for_ncm_property && n >= 16) {
            static const char *const ntb[] = { "NCMH", "NCM0", "NTB16", "NTB64",
                                               "NCM" };
            int at;

            for (at = 0; at < 4; at++) {
                int i;

                for (i = 0; i < 5; i++) {
                    if (!memcmp(buf + at, ntb[i], strlen(ntb[i]))) {
                        vusb_scan_for_ncm_property = false;
                        warn_report("vmapple: endpoint 0x%02x filled an NTB "
                                    "(signature at +%d): looking for the "
                                    "device-tree property now", ep, at);
                        vmapple_ncm_self_configure(NULL);
                        break;
                    }
                }
                if (!vusb_scan_for_ncm_property) {
                    break;
                }
            }
        }
        vusb_link_send(d, VUSB_FRAME_RSP, type, ep, buf, n);
    }
}

/* Retried, because the copy that matters does not exist the moment the ramdisk
 * starts going across: the guest has to boot it first. Cheap enough to try
 * often - tens of milliseconds over the spans it is looked for in. */
#define VUSB_NCM_SCAN_TRIES 12
#define VUSB_NCM_SCAN_GAP_MS 5000

/* The NVRAM pass runs on the same schedule and for the same reason: it looks
 * for property records, and the copy of the tree the running kernel reads does
 * not exist until the guest has booted the ramdisk. Twice at most - once at the
 * first scan, which is the firmware's tree, and once more when the live copy
 * has appeared, because that is the copy the kernel's own NVRAM probe reads. */
static int vusb_nvram_passes;

static void vusb_ncm_scan_fire(void *opaque)
{
    VMAppleVUSBState *d = opaque;

    bool live = false;
    int renamed = vmapple_ncm_self_configure(&live);
    bool cfg_live = false;
    int configured = vmapple_usb_configuration(&cfg_live);

    /* Which USB device configuration the guest builds is a property too, and it
     * is asked for on the same schedule. It keeps scanning even once the NCM
     * rename reports its live copy: for a *booted* guest the copy of the tree it
     * reads is not necessarily the span the ramdisk-era rename called live, and
     * the guest builds its USB interfaces afresh each time it latches the link,
     * so a later copy can still be the one that matters. */
    if (configured) {
        warn_report("vmapple-vusb: %d device-tree %s record%s set this pass; "
                    "the guest's USB device builds its interfaces from that name",
                    configured, "configuration-string",
                    configured == 1 ? "" : "s");
    }

    if (vusb_nvram_passes < (live ? 2 : 1)) {
        vusb_nvram_passes++;
        warn_report("vmapple-vusb: NVRAM pass %d: asking the device-tree copies "
                    "what they say about the store", vusb_nvram_passes);
        vmapple_nvram_geometry();
    }

    /* Stop when the copy the running kernel reads has been renamed: that is the
     * one that changes anything (run 73 renamed only the firmware's copy and
     * the link stayed down, run 75 renamed both and it came up). Otherwise keep
     * looking every five seconds: that copy appears only once the guest has
     * booted the ramdisk, and a search costs tens of milliseconds. */
    if (live) {
        warn_report("vmapple-vusb: %d of the copies renamed there was the one "
                    "the running kernel reads: that is the one that can bring "
                    "the NCM link up", renamed);
    }
    if (live && cfg_live) {
        warn_report("vmapple-vusb: a configuration-string copy in that same "
                    "span was rewritten too: what the guest presents next time "
                    "it latches the link follows the new name");
    }
    if ((!live || (getenv("MBOOT_ADT_CONFIGURATION") && !cfg_live)) &&
        d->ncm_scan_tries > 1) {
        d->ncm_scan_tries--;
        timer_mod(d->ncm_scan, qemu_clock_get_ms(QEMU_CLOCK_VIRTUAL) +
                  VUSB_NCM_SCAN_GAP_MS);
    } else {
        d->ncm_scan_tries = 0;
    }
}

static void vusb_link_frame(VMAppleVUSBState *d, uint8_t kind, uint8_t subtype,
                            uint16_t ep, const uint8_t *payload, uint32_t len)
{
    if (kind == VUSB_FRAME_REQ && subtype == VMAPPLE_VUSB_REQ_DATA &&
        len >= 8 && len <= 8 + 0xff + 1 &&
        (!memcmp(payload, "bootx", 5) ||
         (len > 8 + 5 && !memcmp(payload + 8, "bootx", 5)))) {
        qemu_vmapple_nvram_arm();
    }

    if (kind == VUSB_FRAME_HOST) {
        /* A word from the host side, not a USB message: the bridge has just
         * finished sending the restore ramdisk, so the guest is about to boot
         * it, and whatever device-tree property this machine wants has to be
         * there before the guest's own driver reads it. */
        const char *e = getenv("MBOOT_NCM_SCAN_DELAY_S");
        int delay = e ? atoi(e) : 60;

        if (subtype != 1) {
            warn_report("vmapple-vusb: the bridge sent a host event of "
                        "subtype %u, which this emulator does not know",
                        subtype);
            return;
        }
        vusb_scan_for_ncm_property = false;
        /* A running install reads its tree copies later than a ramdisk does,
         * and the guest's USB function comes up whenever it feels like: with
         * MBOOT_ADT_CONFIGURATION set, ask three times as long. */
        d->ncm_scan_tries = getenv("MBOOT_ADT_CONFIGURATION") ?
                            VUSB_NCM_SCAN_TRIES * 3 : VUSB_NCM_SCAN_TRIES;
        if (delay <= 0) {
            vusb_ncm_scan_fire(d);
            return;
        }
        warn_report("vmapple-vusb: the bridge says the restore ramdisk has "
                    "been sent: searching guest memory for the NCM device-tree "
                    "property in %d seconds, before the guest's driver reads "
                    "it", delay);
        timer_mod(d->ncm_scan, qemu_clock_get_ms(QEMU_CLOCK_VIRTUAL) +
                  (int64_t)delay * 1000);
        return;
    }
    if (kind != VUSB_FRAME_REQ) {
        error_report("vmapple-vusb: the bridge sent frame kind %u, which is "
                     "only ever sent by QEMU", kind);
        return;
    }

    if (subtype == VUSB_LINK_REQ_IN) {
        /* A length with nothing behind it: exactly what the front-end wants to
         * see for an IN transfer. */
        subtype = VMAPPLE_VUSB_REQ_DATA;
    }
    if (!subtype || subtype > VMAPPLE_VUSB_REQ_PAUSE) {
        warn_report("vmapple-vusb: the bridge sent type %u on endpoint 0x%x, "
                    "neither of which the port has", subtype, ep);
        return;
    }
    if (!vusb_queue_request(d, subtype, ep, payload, len)) {
        warn_report("vmapple-vusb: cannot post a %u byte request of type %u on "
                    "endpoint 0x%x: nobody is on the bus or the ring is full",
                    len, subtype, ep);
    }
}

static void vusb_link_read(void *opaque, const uint8_t *buf, int size)
{
    VMAppleVUSBState *d = opaque;

    g_byte_array_append(d->rx, buf, size);

    for (;;) {
        const uint8_t *p = d->rx->data;
        uint32_t len, payload;

        if (d->rx->len < VUSB_FRAME_HDR) {
            return;
        }
        len = ldl_le_p(p + 4);
        /* An IN request announces how much the host may take without sending
         * anything, so there are no payload bytes to wait for. */
        payload = p[1] == VUSB_LINK_REQ_IN ? 0 : len;
        if (len > VUSB_FRAME_MAX) {
            error_report("vmapple-vusb: the bridge announced a %u byte "
                         "message, the most is %d; abandoning that link", len,
                         VUSB_FRAME_MAX);
            g_byte_array_set_size(d->rx, 0);
            return;
        }
        if (d->rx->len < VUSB_FRAME_HDR + payload) {
            return; /* payload still arriving */
        }

        vusb_link_frame(d, p[0], p[1], lduw_le_p(p + 2), p + VUSB_FRAME_HDR,
                        len);
        g_byte_array_remove_range(d->rx, 0, VUSB_FRAME_HDR + payload);
    }
}

static int vusb_link_can_read(void *opaque)
{
    /* A bridge that outruns the guest by the whole ring has lost the plot
     * already: a restore is a ping-pong, and usbmuxd's own window bounds what
     * is in flight. Say so through vusb_queue_request rather than stalling. */
    return 4096;
}

static void vusb_link_event(void *opaque, QEMUChrEvent event)
{
    VMAppleVUSBState *d = opaque;

    trace_vmapple_vusb_link_event(event);

    if (event == CHR_EVENT_OPENED) {
        /* A bridge that joins in the middle of a restore has to be told where
         * it stands: whether some stage of the guest holds the port, and which
         * session's transfers are live. Otherwise a restore client started after
         * the guest was already on the bus would wait for an online announcement
         * that went past long before it connected. */
        vusb_link_state(d);
        return;
    }

    /* Whoever was playing the USB host role has gone away. Anything still
     * queued belongs to a conversation nobody will finish, and the next bridge
     * must not inherit it: the guest would sit waiting for a request from a
     * host that no longer exists. */
    vusb_drop_queue(&d->requests);
    vusb_drop_queue(&d->responses);
}

static void vusb_realize(DeviceState *dev, Error **errp)
{
    VMAppleVUSBState *d = VMAPPLE_VUSB(dev);

    if (d->chr.chr) {
        qemu_chr_fe_set_handlers(&d->chr, vusb_link_can_read, vusb_link_read,
                                 vusb_link_event, NULL, d, NULL, true);
    }
}

static const Property vusb_properties[] = {
    /* The bridge that plays the USB host role. */
    DEFINE_PROP_CHR("chardev", VMAppleVUSBState, chr),
};

static void vusb_instance_init(Object *obj)
{
    VMAppleVUSBState *d = VMAPPLE_VUSB(obj);

    d->ncm_scan = timer_new_ms(QEMU_CLOCK_VIRTUAL, vusb_ncm_scan_fire, d);
    d->ncm_scan_tries = 0;
    g_queue_init(&d->requests);
    g_queue_init(&d->responses);
    d->rx = g_byte_array_new();
}

static void vusb_class_init(ObjectClass *klass, const void *data)
{
    DeviceClass *dc = DEVICE_CLASS(klass);

    dc->desc = "VMApple USB device port (the installer link)";
    dc->realize = vusb_realize;
    device_class_set_props(dc, vusb_properties);
    /* The machine makes one; it has no MMIO and no interrupt line of its own, so
     * there is nowhere to plug one by hand. */
    dc->user_creatable = false;
}

static const TypeInfo vusb_info = {
    .name          = TYPE_VMAPPLE_VUSB,
    .parent        = TYPE_SYS_BUS_DEVICE,
    .instance_size = sizeof(VMAppleVUSBState),
    .instance_init = vusb_instance_init,
    .class_init    = vusb_class_init,
};

static void vusb_register_types(void)
{
    type_register_static(&vusb_info);
}

type_init(vusb_register_types)

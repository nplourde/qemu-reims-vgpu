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
#include "qemu/error-report.h"
#include "trace.h"
#include "hw/vmapple/vusb.h"
#include "hw/core/sysbus.h"
#include "qapi/error.h"

static void vusb_msg_free(gpointer p)
{
    VMAppleVUSBMsg *m = p;

    g_free(m->data);
    g_free(m);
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
    assert(bql_locked());

    /* Coming back on is a new connection too: everything queued before belongs
     * to a stage of the boot chain that no longer exists. */
    d->session++;
    d->online = on;
    vusb_drop_queue(&d->requests);
    vusb_drop_queue(&d->responses);

    trace_vmapple_vusb_online(d->session, on ? "went on" : "went off");
}

bool vusb_queue_request(VMAppleVUSBState *d, uint8_t type, uint8_t ep,
                        const uint8_t *data, uint32_t len)
{
    VMAppleVUSBMsg *m;

    assert(bql_locked());

    if (!d->online || g_queue_get_length(&d->requests) >= VMAPPLE_VUSB_RING) {
        return false;
    }

    m = g_new0(VMAppleVUSBMsg, 1);
    m->type = type;
    m->ep = ep;
    m->len = len;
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
}

uint32_t vusb_next_response(VMAppleVUSBState *d, uint8_t ep, uint8_t *type,
                            uint8_t *buf, uint32_t room)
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
        g_queue_delete_link(&d->responses, it);
        vusb_msg_free(m);
        return n;
    }
    return 0;
}

static void vusb_instance_init(Object *obj)
{
    VMAppleVUSBState *d = VMAPPLE_VUSB(obj);

    g_queue_init(&d->requests);
    g_queue_init(&d->responses);
}

static void vusb_class_init(ObjectClass *klass, const void *data)
{
    DeviceClass *dc = DEVICE_CLASS(klass);

    dc->desc = "VMApple USB device port (the installer link)";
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

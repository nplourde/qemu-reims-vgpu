/*
 * VMApple's kernel-side front-end on the USB device port.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * A virtual Mac shows itself to the machine that installs it as a USB device.
 * Two transports carry the same messages to the same message engine
 * (hw/vmapple/vusb.c), and which one is live depends on which code of the guest
 * owns the port:
 *
 *  - channel 0x00100000 of the backdoor interface, which AVPBooter and iBoot
 *    use and over which a restore runs (hw/vmapple/bdif.c);
 *  - this function, which the kernel's own driver uses once it has the port.
 *
 * What the function must look like is stated twice, independently, and neither
 * statement is an inference:
 *
 *  - Apple's IOKit personality inside its own kernel collection for
 *    VirtualMac2,1 names class AppleVirtIOUSBConfiguration, provider
 *    AppleVirtIOTransport, and exactly one match key,
 *    IOVirtIOPrimaryMatch = 0x1a01106b: vendor 0x106b in the low half, device
 *    0x1a01 in the high. There is no key naming a virtio device type, so the
 *    transport attaches on the PCI identity alone;
 *  - another open implementation of this machine presents virtio device type 0
 *    (unused by the spec) at PCI 106b:1a01, class 0x0c03fe, two virtqueues.
 *
 * The queue contract is stated in include/hw/vmapple/vusb.h and agrees with that
 * implementation: queue 0 carries requests from the host to the guest as a
 * six-byte header {u32 len, u8 endpoint, u8 type} plus payload, into a buffer
 * the guest posted for exactly that; queue 1 carries the guest's answers as a
 * two-byte header {u8 type, u8 endpoint} plus payload. The guest is on the bus
 * from DRIVER_OK and off it at a device reset.
 *
 * Two things here have not been observed from the guest's side and are marked
 * where they are: the queue size offered before the driver sets one, and the
 * config space (none, as in the other implementation; a QEMU virtio function
 * with no config space is legal, and Apple's transport is known to bind to it).
 */

#include "qemu/osdep.h"
#include "hw/pci/pci.h"
#include "hw/virtio/virtio.h"
#include "hw/virtio/virtio-pci.h"
#include "hw/vmapple/vusb.h"
#include "qemu/error-report.h"
#include "qemu/timer.h"
#include "qemu/iov.h"
#include "qemu/module.h"
#include "qapi/error.h"
#include "trace.h"

#define TYPE_VMAPPLE_VIRTIO_USB     "vmapple-virtio-usb"
OBJECT_DECLARE_SIMPLE_TYPE(VMAppleVirtIOUSB, VMAPPLE_VIRTIO_USB)

/* The virtio device type. 0 is unused by the spec and is what the other
 * implementation of this machine uses; Apple's transport does not look at it
 * (see the personality above), which is why patching the PCI IDs afterwards -
 * exactly as hw/vmapple/virtio-blk.c does for storage - works. */
#define VMAPPLE_VIRTIO_USB_TYPE     0

/* Queue 0: what QEMU has for the guest. Queue 1: the guest's answers. */
#define VQ_REQUESTS                 0
#define VQ_RESPONSES                1
#define VQ_NUM                      2

/* Not observed from the guest: the size offered until the driver asks for one
 * of its own. A power of two, at or above what any front-end has asked for. */
#define VQ_MAX_SIZE                 1024

/* The three ways this front-end can withhold a queued bulk OUT from the
 * guest. Until each was a number, a stall in which the link kept writing and
 * the device took nothing - run 236's ninety-seven seconds in which zero
 * bulk OUT transfers reached the guest while its link writes all
 * succeeded - left "the guest's TCP died" and "our OUT path refused" the
 * same unread shape. (The three drop sites RESTORE-ATTEMPT.md names by
 * symbol, g_data_ep_addr, g_abort_all, device_state, belong to Henge's
 * device-side shim at the other end of the bridge, not to this file; this
 * side's are these.) */
enum VUSBOutRefusal {
    OUT_REFUSED_PORT,     /* the port is another front-end's to write */
    OUT_REFUSED_BUFFER,   /* the guest has posted nothing */
    OUT_REFUSED_PACE,     /* the batch cap held the rest for the timer */
    OUT_REFUSED_N
};

struct VMAppleVirtIOUSB {
    VirtIODevice parent_obj;

    /* The port's message engine, looked up rather than reached through the
     * machine: same lookup BDIF uses. */
    VMAppleVUSBState *vusb;

    VirtQueue *requests;
    VirtQueue *responses;

    /* Registered with the engine while this function owns the port. */
    VMAppleVUSBFrontend frontend;

    /* Re-arm after a paced batch has been handed over. */
    QEMUTimer *pace;

    /* Bulk OUT counting: one counter per branch of enum VUSBOutRefusal,
     * completions (frames written into a guest buffer, pushed and
     * notified), and the deepest the engine's queue has ever been. See
     * vmapple_virtio_usb_refused(). */
    uint64_t out_refused[OUT_REFUSED_N];
    uint64_t out_completed;
    int out_depth_max;
    int64_t out_line_ms[OUT_REFUSED_N];
};

static void vmapple_virtio_usb_write_request(VMAppleVirtIOUSB *s,
                                             VirtQueueElement *elem,
                                             const VMAppleVUSBMsg *m,
                                             uint32_t *written)
{
    uint8_t hdr[6];
    uint32_t room = 0, msg_len = 6 + (m->data ? m->len : 0), len_le;
    g_autofree uint8_t *msg = NULL;
    unsigned i;

    for (i = 0; i < elem->in_num; i++) {
        room += elem->in_sg[i].iov_len;
    }

    /* A request is {u32 len, u8 endpoint, u8 type} and then the payload. Same
     * bytes over either transport, so the engine's message needs no reshaping. */
    len_le = cpu_to_le32(m->len);
    memcpy(hdr, &len_le, sizeof(len_le));
    hdr[4] = m->ep;
    hdr[5] = m->type;

    if (room < msg_len) {
        /* The guest sizes its buffers for the largest transfer it intends to
         * take, so a request that does not fit is a wrong assumption about the
         * guest worth saying out loud rather than quietly cutting down. */
        warn_report("vmapple-virtio-usb: request ep 0x%x len %u does not fit "
                    "a %u byte buffer", m->ep, m->len, room);
    }

    msg = g_malloc(msg_len);
    memcpy(msg, hdr, sizeof(hdr));
    if (m->data) {
        memcpy(msg + sizeof(hdr), m->data, m->len);
    }

    *written = iov_from_buf_full(elem->in_sg, elem->in_num, 0, msg, msg_len);
}

/* How long a queued request may sit without a guest buffer before it is worth
 * naming in the log: one guest second of a bulk endpoint taking frames and
 * answering nothing is the fact a restore run would pay to know. */
#define VIRTIO_USB_STALE_MS 1000
/* How soon the pump comes back to a queue it found bufferless. See the
 * pop-NULL branch of vmapple_virtio_usb_deliver(). */
#define VIRTIO_USB_RETRY_MS 1000

/* How many deliveries per endpoint are named before only the count continues:
 * the first VIRTIO_USB_SAMPLE individually, then one counted line every
 * VIRTIO_USB_TALLY on the same endpoint. The cap without the tally was a
 * hole: during run 245's stall the payload endpoints moved hundreds of
 * thousands of frames and the OUT path printed nothing at all, which is the
 * same silence that made "our OUT path refused" and "the guest froze" read
 * alike. With the tally a transferring stream is visible as a heartbeat of
 * its own counts, and a stall window can be read for completions and depth
 * directly off this file instead of reconstructed from response pairs. */
#define VIRTIO_USB_SAMPLE 4
#define VIRTIO_USB_TALLY 4096
/* Even at the tally, a stalled endpoint is silent: during run 245's and run
 * 248's stalls the payload endpoint carried only a probe pair every eight
 * seconds, so the next 4096 boundary never arrived and the OUT path printed
 * nothing during the one window anyone was reading. Every completed delivery
 * also gets the line when the last one was this long ago, which is at most
 * one extra line per ten seconds in a streaming phase (4096 frames at these
 * rates is far under that) and a steady heartbeat in a stalled one. */
#define VIRTIO_USB_HEARTBEAT_MS 10000

/* Wall clock for the lines that have to be read inside the child transcript's
 * stamped windows. QEMU's own prefix carries no time of day. */
static const char *vusb_stamp(void)
{
    static char buf[16];
    struct timeval tv;
    struct tm tm;

    gettimeofday(&tv, NULL);
    localtime_r(&tv.tv_sec, &tm);
    snprintf(buf, sizeof(buf), "[%02d:%02d:%02d.%03d]",
             tm.tm_hour, tm.tm_min, tm.tm_sec, (int)tv.tv_usec / 1000);
    return buf;
}

/* How many transfers one call may hand over before coming back for the rest,
 * and how long it waits before coming back. Both are 0/1 by default meaning no
 * cap, and both are set from the environment (MBOOT_VUSB_PACE_BATCH,
 * MBOOT_VUSB_PACE_MS) because whether the guest tolerates a deep burst is a
 * fact about the guest, not about this device. See the comment on the cap in
 * vmapple_virtio_usb_deliver() for why a cap is plausible at all. */
static int vusb_pace_batch;
static int vusb_pace_ms = 1;

static void vmapple_virtio_usb_deliver(VMAppleVUSBState *d, void *opaque);

/* The counted line of one refusal branch. Rate limited to one line per
 * second per branch, the clock the stale-buffer warning already keeps, but
 * never holding back the first hit of a branch: a branch that normally
 * fires zero times firing once is itself news.
 *
 * The line carries the three numbers that let it be read without any
 * neighbouring line: how many frames the engine is holding for a guest
 * buffer right now and at the deepest, and how many completions this
 * front-end has run. A stall in which an OUT branch fires says which
 * branch and against what depth; a stall in which none of them does says
 * so by the completion counter going on climbing while no refusal line
 * appears. It carries the wall clock like the MBOOT_VUSB_LOG lines, not
 * because the rate limit needs one: the child transcript's stall window is
 * stamped, and these lines are meant to be read inside it. */
static void vmapple_virtio_usb_refused(VMAppleVirtIOUSB *s,
                                       enum VUSBOutRefusal branch,
                                       VMAppleVUSBState *d,
                                       const char *why)
{
    static const char *const names[OUT_REFUSED_N] = {
        "port", "buffer", "pace"
    };
    int depth = vusb_request_count(d);
    int64_t now = qemu_clock_get_ms(QEMU_CLOCK_REALTIME);

    s->out_refused[branch]++;
    if (depth > s->out_depth_max) {
        s->out_depth_max = depth;
    }
    if (s->out_refused[branch] > 1 &&
        now - s->out_line_ms[branch] < VIRTIO_USB_STALE_MS) {
        return;
    }
    s->out_line_ms[branch] = now;

    warn_report("%s vmapple-virtio-usb: bulk OUT refused "
                "here %llu times (%s: %s): %d queued now, %d deepest, "
                "%llu completions so far",
                vusb_stamp(),
                (unsigned long long)s->out_refused[branch],
                names[branch], why, depth, s->out_depth_max,
                (unsigned long long)s->out_completed);
}

static void vmapple_virtio_usb_pace_tick(void *opaque)
{
    VMAppleVirtIOUSB *s = opaque;

    if (s->vusb) {
        vmapple_virtio_usb_deliver(s->vusb, s);
    }
}

/*
 * The engine has something for the guest and this function owns the port: hand
 * it over, one request per buffer the guest posted. Called with the BQL held,
 * from either side - a kick from the guest, or a message from the link.
 */
static void vmapple_virtio_usb_deliver(VMAppleVUSBState *d, void *opaque)
{
    VMAppleVirtIOUSB *s = opaque;
    const VMAppleVUSBMsg *m;
    bool wrote = false;
    int handed = 0;

    if (!d->pci_frontend_on) {
        /* Another front-end - the boot ROM's BDIF channel - owns the port. Its
         * buffers are not ours to write. Counted: a frame reaching this
         * branch mid-restore means the kernel driver let go of the port
         * while the link kept sending, which is a different stall from the
         * guest refusing bytes and used to be invisible. */
        vmapple_virtio_usb_refused(s, OUT_REFUSED_PORT, d,
                                   "another front-end owns the port");
        return;
    }

    while ((m = vusb_peek_request(d)) != NULL) {
        VirtQueueElement *elem;
        uint32_t written = 0;

        elem = virtqueue_pop(s->requests, sizeof(VirtQueueElement));
        if (!elem) {
            /* The guest has no receive buffer posted right now. The request
             * stays queued, and the next time it kicks this queue the request
             * is still there.
             *
             * Say when it has stayed there long enough to matter, because this
             * is the only place in the whole path that can tell a bridge the
             * difference between "the host's bytes were taken" and "the device
             * wanted them": the link's own write always succeeds, and an
             * endpoint that answers nothing looks exactly like one that
             * receives everything and drops it. Rate-limited, since a guest
             * that never posts buffers would otherwise print once per frame. */
            vmapple_virtio_usb_refused(s, OUT_REFUSED_BUFFER, d,
                                       "the guest has posted no receive buffer");
            /* Run 255 ended this way: the frame that made the guest's mux go
             * quiet was queued here at 01:21:41.334, the driver posted its
             * replacement buffer 18 ms later, and the pump was never entered
             * again for that buffer - an hour afterwards the queue counters
             * still read one chain posted (shadow 61615) and one chain never
             * taken (last_avail 61614). Whatever the driver's doorbell did,
             * the pump deciding "no buffers" and then sleeping on it is the
             * thing that turns a missed kick into a dead restore: nothing
             * else re-drives this queue from the device side. Come back at
             * one second until the queue is empty or the port changes hands;
             * a ring with real buffers takes the frame on the next beat, and
             * one that genuinely has none only costs a timer wakeup. */
            timer_mod(s->pace, qemu_clock_get_ms(QEMU_CLOCK_REALTIME) +
                       VIRTIO_USB_RETRY_MS);
            if (m->ep && vusb_msg_age_ms(m) >= VIRTIO_USB_STALE_MS) {
                static int64_t last_warn_ms;
                int64_t now = qemu_clock_get_ms(QEMU_CLOCK_REALTIME);

                if (now - last_warn_ms >= VIRTIO_USB_STALE_MS) {
                    last_warn_ms = now;
                    warn_report("vmapple-virtio-usb: request type=%u ep=0x%02x "
                                "len=%u has waited %lld ms for a guest buffer "
                                "(%d queued, none posted)",
                                m->type, m->ep, m->len,
                                (long long)vusb_msg_age_ms(m),
                                vusb_request_count(d));
                }
            }
            break;
        }

        vmapple_virtio_usb_write_request(s, elem, m, &written);
        /* The completion of this frame is counted before the lines that
         * describe it, so "N completions total" includes the frame the line
         * names. */
        s->out_completed++;
        /* Both halves of the answer, stated positively: the first few bulk
         * deliveries by endpoint, so a run can say "the guest posted a buffer
         * and took this frame N ms after it was queued" instead of inferring it
         * from the absence of a complaint, and a count afterwards so the total
         * is on the record. */
        if (m->ep) {
            static int seen[256];
            static int64_t tally_ms;
            int64_t now = qemu_clock_get_ms(QEMU_CLOCK_REALTIME);

            seen[m->ep]++;
            if (seen[m->ep] <= VIRTIO_USB_SAMPLE ||
                seen[m->ep] % VIRTIO_USB_TALLY == 0 ||
                now - tally_ms >= VIRTIO_USB_HEARTBEAT_MS) {
                tally_ms = now;
                warn_report("%s vmapple-virtio-usb: guest took request "
                            "type=%u ep=0x%02x len=%u %lld ms after it was "
                            "queued (#%d on this endpoint, %d still queued, "
                            "%llu completions total)",
                            vusb_stamp(),
                            m->type, m->ep, m->len,
                            (long long)vusb_msg_age_ms(m), seen[m->ep],
                            vusb_request_count(d),
                            (unsigned long long)s->out_completed);
            }
        }
        if (m->ep && vusb_msg_age_ms(m) >= VIRTIO_USB_STALE_MS) {
            warn_report("vmapple-virtio-usb: request type=%u ep=0x%02x len=%u "
                        "reached the guest only after %lld ms",
                        m->type, m->ep, m->len,
                        (long long)vusb_msg_age_ms(m));
        }
        trace_vmapple_virtio_usb_request(m->type, m->ep, m->len, written);
        vusb_drop_request(d);
        /* written bytes of a buffer the guest posted for exactly this. */
        virtqueue_push(s->requests, elem, written);
        g_free(elem);
        wrote = true;

        /* One notification per transfer, not one per batch.
         *
         * What the runs showed: three times now the guest took whole batches of
         * our frames into its own buffers and then made nothing of part of
         * them. Its mux counted exactly the frames it acted on, and the frames
         * it had *not* acted on were whole transfers, sitting in buffers it had
         * posted and we had filled: two short of us in one run, two segments in
         * another, six segments in the next - while every buffer slot it offers
         * stays live (no "reached the guest only after N ms" warning once in
         * three runs, so it is never slow to post) and every frame it does send
         * reaches us (no dropped responses either). When that happens the guest
         * is not busy: all four of its CPUs sit parked in one kernel wait loop
         * - an out-of-circuit wait on a flag at [x20,#0x298], with WFE between
         * checks and a deadline being recomputed - so nothing in it is spinning,
         * panicking or paging; it is asleep waiting for a completion that never
         * arrives. And the wait began at the moment its block device went quiet
         * (the last two requests in the log are FLUSHes, completed status=0).
         *
         * The likeliest thing on our side of that is the batching itself: one
         * interrupt for ten transfers says "something arrived", and a driver
         * that takes one transfer per notification then goes back to sleep with
         * nine still in its ring. A batch of ten would show up as nine frames
         * the guest never mentions - which is the shape of every stall we have.
         * So notify each time we hand over a transfer, and let the guest see one
         * reason to look per thing to look at. No feature bit is involved here:
         * this device offers only VIRTIO_F_VERSION_1, so virtio_notify does
         * signal every time. */
        virtio_notify(VIRTIO_DEVICE(s), s->requests);

        /* Hand over at most vusb_pace_batch transfers per go and come back for
         * the rest on a timer.
         *
         * Why: the guest's own counters never mention whole transfers we have
         * written into buffers it posted, and the group that goes missing is
         * bigger the faster we come - two frames in one run (its mux had 2447
         * of our 2449), two segments in another, six in a third, seven in a
         * fourth, and in each of those the guest then slept (all four CPUs
         * parked in one kernel wait) instead of answering a retransmission.
         * Run 203, which is the run that got furthest, is the one where data
         * arrived on the slowest clock - 1.4 MB/s, holes of two segments, and
         * 81 retransmissions the guest answered. What no run has done is hand
         * the guest a *shallow* burst on purpose. If the guest's device stack
         * has a small fixed queue above the virtio ring and drops what does not
         * fit, then a cap here is the whole fix, and nothing on the TCP side
         * was ever wrong. */
        if (vusb_pace_batch > 0 && ++handed >= vusb_pace_batch &&
            vusb_peek_request(d) != NULL) {
            vmapple_virtio_usb_refused(s, OUT_REFUSED_PACE, d,
                                       "the pace cap held the rest for the "
                                       "timer");
            timer_mod(s->pace, qemu_clock_get_ms(QEMU_CLOCK_REALTIME) +
                       (vusb_pace_ms > 0 ? vusb_pace_ms : 1));
            break;
        }
    }

    (void)wrote;
}

/* The guest is answering: read its buffers and put them through the engine. */
static void vmapple_virtio_usb_collect(VMAppleVirtIOUSB *s)
{
    VirtQueueElement *elem;
    bool any = false;

    while ((elem = virtqueue_pop(s->responses,
                                 sizeof(VirtQueueElement))) != NULL) {
        uint8_t hdr[2];
        uint32_t room = 0, i;

        for (i = 0; i < elem->out_num; i++) {
            room += elem->out_sg[i].iov_len;
        }

        if (room >= sizeof(hdr)) {
            g_autofree uint8_t *payload = NULL;
            uint32_t got;

            iov_to_buf_full(elem->out_sg, elem->out_num, 0, hdr, sizeof(hdr));
            room -= sizeof(hdr);
            if (room) {
                payload = g_malloc(room);
                got = iov_to_buf_full(elem->out_sg, elem->out_num,
                                      sizeof(hdr), payload, room);
            } else {
                got = 0;
            }
            trace_vmapple_virtio_usb_response(hdr[0], hdr[1], got);
            vusb_put_response(s->vusb, hdr[0], hdr[1], payload, got);
        } else {
            warn_report("vmapple-virtio-usb: a %u byte answer is too short "
                        "for a two byte header", room);
        }

        virtqueue_push(s->responses, elem, 0);
        g_free(elem);
        any = true;
    }

    if (any) {
        virtio_notify(VIRTIO_DEVICE(s), s->responses);
    }
}

/* A kick says which queue the guest touched. */
static void vmapple_virtio_usb_kick(VirtIODevice *vdev, VirtQueue *vq)
{
    VMAppleVirtIOUSB *s = VMAPPLE_VIRTIO_USB(vdev);

    if (!s->vusb) {
        return;
    }
    trace_vmapple_virtio_usb_queue(vq == s->responses ? 1 : 0,
                                   vusb_request_count(s->vusb));
    if (vq == s->responses) {
        vmapple_virtio_usb_collect(s);
    } else if (vq == s->requests) {
        /* The guest has posted more room for requests. */
        vmapple_virtio_usb_deliver(s->vusb, s);
    }
}

/*
 * The port is taken by whoever reaches DRIVER_OK, which is the same rule the
 * engine states for the ROM's channel: from DRIVER_OK a stage of the guest is
 * on the bus, and at a device reset (status 0) it is off it again. Whichever way
 * the handover goes, both queues are dropped: they belong to whoever was
 * talking before, and a buffer the ROM posted is memory the kernel owns now.
 */
static int vmapple_virtio_usb_set_status(VirtIODevice *vdev, uint8_t val)
{
    VMAppleVirtIOUSB *s = VMAPPLE_VIRTIO_USB(vdev);
    bool on = val & VIRTIO_CONFIG_S_DRIVER_OK;

    if (!s->vusb || on == s->vusb->pci_frontend_on) {
        return 0;
    }

    trace_vmapple_virtio_usb_status(val, on);
    s->vusb->pci_frontend_on = on;

    /* A new claim on the bus starts the counting at zero: the queue these
     * counters describe was just dropped with the old session, a count "so
     * far" that spans a session boundary answers a question nobody
     * asked. */
    memset(s->out_refused, 0, sizeof(s->out_refused));
    memset(s->out_line_ms, 0, sizeof(s->out_line_ms));
    s->out_completed = 0;
    s->out_depth_max = 0;
    if (on) {
        /* The kernel has the port; nothing may go to the ROM's buffers again. */
        s->vusb->rom_frontend_on = false;
        vusb_attach_frontend(s->vusb, &s->frontend);
    } else if (s->vusb->frontend == &s->frontend) {
        /* Going away, and BDIF re-attaches the next time its channel is used.
         * Until then nothing is delivered by anyone, which is right: nobody is
         * on the bus. */
        s->vusb->frontend = NULL;
    }

    /* Whether a kernel driving this function says anything to the bridge is
     * decided just below, and when it does not, the absence is the fact worth
     * having: with only the wall clock beside it can a run tell whether a
     * restore client's thirty seconds ran out before or after the guest's own
     * USB driver was ready. */
    if (getenv("MBOOT_VUSB_LOG")) {
        struct timeval tv;
        struct tm tm;
        gettimeofday(&tv, NULL);
        localtime_r(&tv.tv_sec, &tm);
        error_report("[%02d:%02d:%02d.%03d] vmapple virtio-usb pci: driver "
                     "status 0x%02x, %s the bus%s", tm.tm_hour, tm.tm_min,
                     tm.tm_sec, (int)tv.tv_usec / 1000, val & 0xff,
                     on ? "taking" : "leaving",
                     s->vusb->rom_frontend_on ? " (kept quiet: the ROM's "
                                              "channel still claims the port)"
                                              : "");
    }

    if (!s->vusb->rom_frontend_on) {
        vusb_set_online(s->vusb, on);
    }
    return 0;
}

static uint64_t vmapple_virtio_usb_get_features(VirtIODevice *vdev,
                                                uint64_t features,
                                                Error **errp)
{
    /* The same feature set the other implementation of this machine offers: a
     * modern device with nothing vendor-specific in it. */
    virtio_add_feature(&features, VIRTIO_F_VERSION_1);
    return features;
}

static void vmapple_virtio_usb_realize(DeviceState *dev, Error **errp)
{
    VirtIODevice *vdev = VIRTIO_DEVICE(dev);
    VMAppleVirtIOUSB *s = VMAPPLE_VIRTIO_USB(dev);

    /* No device-specific config space, as in the other implementation of this
     * function; Apple's transport is known to bind to that. */
    virtio_init(vdev, VMAPPLE_VIRTIO_USB_TYPE, 0);

    s->requests = virtio_add_queue(vdev, VQ_MAX_SIZE,
                                   vmapple_virtio_usb_kick);
    s->responses = virtio_add_queue(vdev, VQ_MAX_SIZE,
                                    vmapple_virtio_usb_kick);

    {
        const char *e = getenv("MBOOT_VUSB_PACE_BATCH");
        vusb_pace_batch = e ? atoi(e) : 0;
        e = getenv("MBOOT_VUSB_PACE_MS");
        if (e) {
            vusb_pace_ms = atoi(e);
        }
        if (vusb_pace_batch < 0) {
            vusb_pace_batch = 0;
        }
        if (vusb_pace_ms < 1) {
            vusb_pace_ms = 1;
        }
    }
    s->pace = timer_new_ms(QEMU_CLOCK_REALTIME,
                           vmapple_virtio_usb_pace_tick, s);

    s->vusb = vusb_find();
    if (!s->vusb) {
        warn_report("vmapple-virtio-usb: no USB device port in this machine; "
                    "the function will enumerate and negotiate but carry "
                    "nothing. Start the machine with -machine vusb-chardev=... "
                    "to give it one.");
        return;
    }

    s->frontend.opaque = s;
    s->frontend.deliver = vmapple_virtio_usb_deliver;
    /* Not attached yet: the boot ROM's channel may take the port first, and the
     * kernel's driver is what makes this front-end live. */
}

static void vmapple_virtio_usb_unrealize(DeviceState *dev)
{
    VirtIODevice *vdev = VIRTIO_DEVICE(dev);
    VMAppleVirtIOUSB *s = VMAPPLE_VIRTIO_USB(dev);

    if (s->vusb && s->vusb->frontend == &s->frontend) {
        s->vusb->frontend = NULL;
    }
    virtio_delete_queue(s->requests);
    virtio_delete_queue(s->responses);
    virtio_cleanup(vdev);
}

static const VMStateDescription vmapple_virtio_usb_vmstate = {
    .name = "vmapple-virtio-usb",
    .minimum_version_id = 1,
    .version_id = 1,
    .fields = (const VMStateField[]) {
        VMSTATE_VIRTIO_DEVICE,
        VMSTATE_END_OF_LIST()
    },
};

static void vmapple_virtio_usb_class_init(ObjectClass *klass, const void *data)
{
    DeviceClass *dc = DEVICE_CLASS(klass);
    VirtioDeviceClass *vdc = VIRTIO_DEVICE_CLASS(klass);

    dc->desc = "VMApple USB device port, the kernel's front-end";
    set_bit(DEVICE_CATEGORY_NETWORK, dc->categories);
    dc->vmsd = &vmapple_virtio_usb_vmstate;
    vdc->realize = vmapple_virtio_usb_realize;
    vdc->unrealize = vmapple_virtio_usb_unrealize;
    vdc->get_features = vmapple_virtio_usb_get_features;
    vdc->set_status = vmapple_virtio_usb_set_status;
}

static const TypeInfo vmapple_virtio_usb_info = {
    .name          = TYPE_VMAPPLE_VIRTIO_USB,
    .parent        = TYPE_VIRTIO_DEVICE,
    .instance_size = sizeof(VMAppleVirtIOUSB),
    .class_init    = vmapple_virtio_usb_class_init,
};

/* ---------------------------------------------------------------------------
 * vmapple-virtio-usb-pci: the same device on the PCIe bus of a vmapple machine.
 * ------------------------------------------------------------------------- */

#define TYPE_VMAPPLE_VIRTIO_USB_PCI "vmapple-virtio-usb-pci"
OBJECT_DECLARE_SIMPLE_TYPE(VMAppleVirtIOUSBPCI, VMAPPLE_VIRTIO_USB_PCI)

struct VMAppleVirtIOUSBPCI {
    VirtIOPCIProxy parent_obj;
    VMAppleVirtIOUSB vdev;
};

/* virtio-pci derives its PCI identity from the virtio device type, and there is
 * no entry for a type this spec does not define. Patch the identity back, the
 * same way hw/vmapple/virtio-blk.c does for 106b:1a00. */
static void vmapple_virtio_usb_pci_realize(VirtIOPCIProxy *vpci_dev,
                                           Error **errp)
{
    VMAppleVirtIOUSBPCI *dev = VMAPPLE_VIRTIO_USB_PCI(vpci_dev);
    DeviceState *vdev = DEVICE(&dev->vdev);
    uint8_t *config = vpci_dev->pci_dev.config;
    int offset, previous = PCI_CAPABILITY_LIST;
    uint8_t capabilities[PCI_CONFIG_SPACE_SIZE] = { 0 };

    if (vpci_dev->nvectors == DEV_NVECTORS_UNSPECIFIED) {
        /* One per queue plus the configuration change vector. Whether Apple's
         * driver asks for MSI-X at all has not been observed; INTx stays
         * available either way. */
        vpci_dev->nvectors = VQ_NUM + 1;
    }

    qdev_realize(vdev, BUS(&vpci_dev->bus), errp);
    if (errp && *errp) {
        return;
    }

    pci_config_set_vendor_id(config, PCI_VENDOR_ID_APPLE);
    pci_config_set_device_id(config, PCI_DEVICE_ID_APPLE_VIRTIO_USB);
    pci_set_word(config + PCI_SUBSYSTEM_VENDOR_ID, PCI_VENDOR_ID_APPLE);
    pci_set_word(config + PCI_SUBSYSTEM_ID, PCI_DEVICE_ID_APPLE_VIRTIO_USB);

    /* Class: serial bus, USB device programming interface - what the port is.
     * virtio-pci derived the class from the device type it does not know, so
     * this goes back over what it wrote, along with the vendor and device IDs. */
    pci_set_byte(config + PCI_CLASS_PROG, 0xfe);
    pci_set_word(config + PCI_CLASS_DEVICE, PCI_CLASS_SERIAL_USB);

    /* The same capability-ordering lesson hw/vmapple/virtio-blk.c records:
     * Apple's cached capability lookup and its fallback disagree on descending
     * lists. Keep QEMU's capabilities and offsets, enumerate in address order. */
    for (offset = config[PCI_CAPABILITY_LIST]; offset;
         offset = config[offset + PCI_CAP_LIST_NEXT]) {
        capabilities[offset] = 1;
    }
    for (offset = PCI_CONFIG_HEADER_SIZE; offset < PCI_CONFIG_SPACE_SIZE;
         offset++) {
        if (capabilities[offset]) {
            config[previous] = offset;
            previous = offset + PCI_CAP_LIST_NEXT;
        }
    }
    config[previous] = 0;
}

static void vmapple_virtio_usb_pci_class_init(ObjectClass *klass,
                                              const void *data)
{
    DeviceClass *dc = DEVICE_CLASS(klass);
    VirtioPCIClass *k = VIRTIO_PCI_CLASS(klass);
    PCIDeviceClass *pcidev_k = PCI_DEVICE_CLASS(klass);

    set_bit(DEVICE_CATEGORY_NETWORK, dc->categories);
    dc->desc = "VMApple USB device port (kernel front-end)";
    k->realize = vmapple_virtio_usb_pci_realize;
    pcidev_k->vendor_id = PCI_VENDOR_ID_APPLE;
    pcidev_k->device_id = PCI_DEVICE_ID_APPLE_VIRTIO_USB;
    pcidev_k->revision = VIRTIO_PCI_ABI_VERSION;
    pcidev_k->class_id = PCI_CLASS_SERIAL_USB;
}

static void vmapple_virtio_usb_pci_instance_init(Object *obj)
{
    VMAppleVirtIOUSBPCI *dev = VMAPPLE_VIRTIO_USB_PCI(obj);

    virtio_instance_init_common(obj, &dev->vdev, sizeof(dev->vdev),
                                TYPE_VMAPPLE_VIRTIO_USB);
}

static const VirtioPCIDeviceTypeInfo vmapple_virtio_usb_pci_info = {
    .generic_name  = TYPE_VMAPPLE_VIRTIO_USB_PCI,
    .instance_size = sizeof(VMAppleVirtIOUSBPCI),
    .instance_init = vmapple_virtio_usb_pci_instance_init,
    .class_init    = vmapple_virtio_usb_pci_class_init,
};

static void vmapple_virtio_usb_register_types(void)
{
    type_register_static(&vmapple_virtio_usb_info);
    virtio_pci_types_register(&vmapple_virtio_usb_pci_info);
}

type_init(vmapple_virtio_usb_register_types)

/*
 * VMApple Backdoor Interface
 *
 * Copyright © 2023 Amazon.com, Inc. or its affiliates. All Rights Reserved.
 *
 * This work is licensed under the terms of the GNU GPL, version 2 or later.
 * See the COPYING file in the top-level directory.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "qemu/osdep.h"
#include "qemu/units.h"
#include "qemu/log.h"
#include "qemu/error-report.h"
#include "qemu/bswap.h"
#include "qemu/module.h"
#include "qemu/timer.h"
#include "trace.h"
#include "hw/vmapple/vmapple.h"
#include "hw/core/irq.h"
#include "hw/core/qdev.h"
#include "hw/core/sysbus.h"
#include "hw/block/block.h"
#include "qapi/error.h"
#include "system/block-backend.h"
#include "system/dma.h"
#include "hw/vmapple/vusb.h"

OBJECT_DECLARE_SIMPLE_TYPE(VMAppleBdifState, VMAPPLE_BDIF)

struct VMAppleBdifState {
    SysBusDevice parent_obj;

    BlockBackend *aux;
    BlockBackend *root;
    MemoryRegion mmio;

    /* Channel 0x00100000, the USB device port, when this machine has one. Looked
     * up on first use: a -device on the command line does not exist yet when
     * the machine is realized. */
    VMAppleVUSBState *vusb;
    VMAppleVUSBFrontend frontend;
    /* Which queue a REG_CMD write refers to, and the interrupt the guest asked
     * for. Two submissions in flight at most, one per queue. */
    uint32_t usb_qsel, usb_irq;
    /* The line this machine wired to the GIC for the USB channel, and the timer
     * that lets go of it. See bdif_usb_interrupt(). */
    qemu_irq usb_irq_line;
    QEMUTimer *usb_irq_timer;
    struct VMAppleBdifUSBQueue {
        /* A chain the guest submitted whose transfer has not completed. */
        uint64_t pending;
        bool done;
    } usb_q[2];
};

#define VMAPPLE_BDIF_SIZE   0x00200000

#define REG_DEVID_MASK      0xffff0000
#define DEVID_ROOT          0x00000000
#define DEVID_AUX           0x00010000
#define DEVID_USB           0x00100000

#define REG_STATUS          0x0
#define REG_STATUS_ACTIVE     BIT(0)
#define REG_CFG             0x4
#define REG_CFG_ACTIVE        BIT(1)
#define REG_UNK1            0x8
#define REG_BUSY            0x10
#define REG_BUSY_READY        BIT(0)
#define REG_UNK2            0x400
#define REG_IRQ             0x404
#define REG_CMD             0x408
#define REG_QSEL            0x410
#define REG_NEXT_DEVICE     0x420
#define REG_UNK3            0x434

/* A submission on the USB channel is a chain of up to five of these: {addr, len,
 * 1, flags} where bit 0 says another descriptor follows and bit 1 says the
 * device writes that buffer. */
#define VUSB_CHAIN_MAX          5
#define VUSB_DESC_SIZE          16
#define VUSB_DESC_FLAG_NEXT     BIT(0)
#define VUSB_DESC_FLAG_DEV_WR   BIT(1)

typedef struct VblkSector {
    uint32_t pad;
    uint32_t pad2;
    uint32_t sector;
    uint32_t pad3;
} VblkSector;

typedef struct VblkReqCmd {
    uint64_t addr;
    uint32_t len;
    uint32_t flags;
} VblkReqCmd;

typedef struct VblkReq {
    VblkReqCmd sector;
    VblkReqCmd data;
    VblkReqCmd retval;
} VblkReq;

#define VBLK_DATA_FLAGS_READ  0x00030001
#define VBLK_DATA_FLAGS_WRITE 0x00010001

#define VBLK_RET_SUCCESS  0
#define VBLK_RET_FAILED   1

/*
 * Channel 0x00100000: the USB device port, device type 0x1a01. The boot ROM
 * (AVPBooter, then iBoot) runs the installer link through here; once the guest's
 * kernel has its own driver for the port, that driver uses the virtio function
 * instead and this channel goes quiet. Two queues: 0 carries what QEMU has for
 * the guest, 1 the guest's answers.
 */

typedef struct VusbDesc {
    uint64_t addr;
    uint32_t len;
    uint16_t one;
    uint16_t flags;
} QEMU_PACKED VusbDesc;

static VMAppleVUSBState *bdif_usb_get(VMAppleBdifState *s)
{
    if (!s->vusb) {
        s->vusb = vusb_find();
    }
    if (s->vusb && s->vusb->frontend != &s->frontend) {
        /* Re-claim the port every time its channel is used, not only the first
         * time: the kernel's virtio front-end takes it when its driver reaches
         * DRIVER_OK, and a later boot stage on this channel is the ROM again. */
        vusb_attach_frontend(s->vusb, &s->frontend);
    }
    return s->vusb;
}

/* Walk a submitted chain, copying to (where the device writes) or from its
 * buffers, and report through room how much the chain offers in that direction.
 * Returns how many bytes were copied. */
static uint32_t bdif_usb_walk(VMAppleBdifState *s, uint64_t chain,
                              bool device_writes, uint8_t *buf, uint32_t len,
                              uint32_t *room)
{
    uint32_t done = 0, total = 0;
    int i;

    for (i = 0; i < VUSB_CHAIN_MAX; i++) {
        VusbDesc dsc;
        uint64_t addr;
        uint32_t dlen;
        uint16_t flags;

        if (dma_memory_read(&address_space_memory,
                            chain + (uint64_t)VUSB_DESC_SIZE * i,
                            &dsc, sizeof(dsc), MEMTXATTRS_UNSPECIFIED) != MEMTX_OK) {
            break;
        }
        addr = le64_to_cpu(dsc.addr);
        dlen = le32_to_cpu(dsc.len);
        flags = le16_to_cpu(dsc.flags);

        if (!!(flags & VUSB_DESC_FLAG_DEV_WR) == device_writes) {
            uint32_t n = MIN(dlen, len - done);

            total += dlen;
            if (n && buf) {
                MemTxResult r;

                if (device_writes) {
                    r = address_space_write(&address_space_memory, addr,
                                            MEMTXATTRS_UNSPECIFIED,
                                            buf + done, n);
                } else {
                    r = dma_memory_read(&address_space_memory, addr, buf + done,
                                        n, MEMTXATTRS_UNSPECIFIED);
                }
                if (r != MEMTX_OK) {
                    break;
                }
                done += n;
            }
        }
        if (!(flags & VUSB_DESC_FLAG_NEXT)) {
            break;
        }
    }

    if (room) {
        *room = total;
    }
    return done;
}

/* What Apple's own front-end does to learn that a submission completed is poll
 * REG_BUSY: measured over a run of AVPBooter.vmapple2, it wrote REG_QSEL and
 * read REG_BUSY 21 million times while waiting for the first request of a
 * restore, and never took an interrupt. A driver written for Apple's real
 * hardware will not poll: it names an interrupt in REG_IRQ and waits on it,
 * which is what the line below is for.
 *
 * The assertion is held briefly and then let go by itself. No register anyone
 * has seen acknowledges a completion, so waiting for one that may never arrive
 * would strand the channel with the line stuck high. */
static void bdif_usb_irq_release(void *opaque)
{
    VMAppleBdifState *s = opaque;

    trace_bdif_usb_irq(s->usb_irq, 0);
    qemu_set_irq(s->usb_irq_line, 0);
}

static void bdif_usb_interrupt(VMAppleBdifState *s)
{
    if (!s->usb_irq_line) {
        /* A -device with no vmapple machine behind it: nothing to ring. */
        return;
    }
    trace_bdif_usb_irq(s->usb_irq, 1);
    qemu_set_irq(s->usb_irq_line, 1);
    timer_mod(s->usb_irq_timer,
              qemu_clock_get_ms(QEMU_CLOCK_REALTIME) + 10);
}

/* Queue 0 has a buffer from the guest and QEMU has a request for it: fill it. */
static void bdif_usb_deliver(VMAppleVUSBState *d, void *opaque)
{
    VMAppleBdifState *s = opaque;
    struct VMAppleBdifUSBQueue *q = &s->usb_q[0];
    const VMAppleVUSBMsg *m;
    g_autofree uint8_t *msg = NULL;
    uint32_t room = 0, msg_len, len_le;

    /* The boot ROM owns the port between enabling this channel and handing it to
     * its kernel driver. A buffer posted by a front-end that no longer owns the
     * port is memory the other side owns now. */
    if (!d->rom_frontend_on || !q->pending || q->done) {
        if (!q->done && vusb_request_count(d) > 0) {
            static int64_t last_ms;
            int64_t now = qemu_clock_get_ms(QEMU_CLOCK_REALTIME);
            if (now - last_ms > 2000) {
                warn_report("bdif usb: %d request(s) waiting, guest not "
                            "arming q0 (rom=%d pending=0x%lx done=%d)",
                            vusb_request_count(d), d->rom_frontend_on,
                            (unsigned long)q->pending, q->done);
                last_ms = now;
            }
        }
        return;
    }

    m = vusb_peek_request(d);
    if (!m) {
        return;
    }

    /* A request is a six-byte header, {u32 len, u8 endpoint, u8 type}, and then
     * the payload. */
    msg_len = 6 + (m->data ? m->len : 0);
    msg = g_malloc(msg_len);
    len_le = cpu_to_le32(m->len);
    memcpy(msg, &len_le, sizeof(len_le));
    msg[4] = m->ep;
    msg[5] = m->type;
    if (m->data) {
        memcpy(msg + 6, m->data, m->len);
    }

    bdif_usb_walk(s, q->pending, true, msg, msg_len, &room);
    if (room < msg_len) {
        /* The guest sizes its buffers for the largest transfer it will take, so
         * a request that does not fit is a bug worth shouting about rather than
         * quietly cutting down. */
        warn_report("bdif usb: request ep 0x%x len %u does not fit a %u byte "
                    "buffer", m->ep, m->len, room);
    }
    vusb_drop_request(d);
    q->done = true;
    q->pending = 0;
    bdif_usb_interrupt(s);
}

static uint64_t bdif_usb_read(VMAppleBdifState *s, uint64_t reg)
{
    switch (reg) {
    case REG_STATUS:
        return REG_STATUS_ACTIVE;
    case REG_CFG:
        return VMAPPLE_VUSB_DEVICE_TYPE;
    case REG_UNK1:
        return 0x420;
    case REG_BUSY:
        if (s->usb_qsel >= ARRAY_SIZE(s->usb_q)) {
            return 0;
        }
        /* Idle means nothing is outstanding on the selected queue. */
        return s->usb_q[s->usb_qsel].done ? 1 : 0;
    case REG_UNK2:
        return 1;
    case REG_IRQ:
        return s->usb_irq;
    case REG_QSEL:
        return s->usb_qsel;
    case REG_UNK3:
        return 0;
    case REG_NEXT_DEVICE:
        return ~0ULL;
    default:
        return 0;
    }
}

static void bdif_usb_write(VMAppleBdifState *s, uint64_t reg, uint64_t value)
{
    struct VMAppleBdifUSBQueue *q;

    switch (reg) {
    case REG_UNK2:
        /* A stage of the boot chain connecting to the port, or leaving it. */
        warn_report("bdif usb: channel owner flag -> %u (session reset)",
                    (unsigned)value);
        s->vusb->rom_frontend_on = value != 0;
        vusb_set_online(s->vusb, value != 0);
        s->usb_q[0].pending = s->usb_q[1].pending = 0;
        s->usb_q[0].done = s->usb_q[1].done = true;
        break;
    case REG_IRQ:
        s->usb_irq = value;
        break;
    case REG_QSEL:
        s->usb_qsel = value;
        break;
    case REG_CMD:
        if (s->usb_qsel >= ARRAY_SIZE(s->usb_q)) {
            break;
        }
        q = &s->usb_q[s->usb_qsel];
        q->done = false;
        if (s->usb_qsel == 0) {
            q->pending = value;
            static int armed_logged;
            if (armed_logged < 40) {
                warn_report("bdif usb: guest armed q0 chain 0x%lx with %d "
                            "request(s) waiting%s", (unsigned long)value,
                            vusb_request_count(s->vusb),
                            armed_logged == 39 ? " (last)" : "");
                armed_logged++;
            }
            bdif_usb_deliver(s->vusb, s);
            break;
        }
        /* Queue 1: the guest is answering. Read the message out of the chain
         * now: the guest is done with the buffer the moment it submits it. */
        if (!s->vusb->rom_frontend_on) {
            break;
        }
        {
            uint32_t room = 0, n;
            g_autofree uint8_t *msg = NULL;

            bdif_usb_walk(s, value, false, NULL, 0, &room);
            msg = g_malloc(room);
            n = bdif_usb_walk(s, value, false, msg, room, NULL);
            if (n >= 2) {
                vusb_put_response(s->vusb, msg[0], msg[1], msg + 2, n - 2);
            }
        }
        q->done = true;
        break;
    default:
        break;
    }
}

static uint64_t bdif_read(void *opaque, hwaddr offset, unsigned size)
{
    uint64_t ret = -1;
    uint64_t devid = offset & REG_DEVID_MASK;

    if (devid == DEVID_USB && bdif_usb_get(opaque)) {
        VMAppleBdifState *s = opaque;
        uint64_t v = bdif_usb_read(s, offset & ~REG_DEVID_MASK);

        trace_bdif_read(offset, size, v);
        return v;
    }

    switch (offset & ~REG_DEVID_MASK) {
    case REG_STATUS:
        ret = REG_STATUS_ACTIVE;
        break;
    case REG_CFG:
        ret = REG_CFG_ACTIVE;
        break;
    case REG_UNK1:
        ret = 0x420;
        break;
    case REG_BUSY:
        ret = REG_BUSY_READY;
        break;
    case REG_UNK2:
        ret = 0x1;
        break;
    case REG_UNK3:
        ret = 0x0;
        break;
    case REG_NEXT_DEVICE:
        switch (devid) {
        case DEVID_ROOT:
            ret = 0x8000000;
            break;
        case DEVID_AUX:
            ret = 0x10000;
            break;
        }
        break;
    }

    trace_bdif_read(offset, size, ret);
    return ret;
}

static void le2cpu_sector(VblkSector *sector)
{
    sector->sector = le32_to_cpu(sector->sector);
}

static void le2cpu_reqcmd(VblkReqCmd *cmd)
{
    cmd->addr = le64_to_cpu(cmd->addr);
    cmd->len = le32_to_cpu(cmd->len);
    cmd->flags = le32_to_cpu(cmd->flags);
}

static void le2cpu_req(VblkReq *req)
{
    le2cpu_reqcmd(&req->sector);
    le2cpu_reqcmd(&req->data);
    le2cpu_reqcmd(&req->retval);
}

static void vblk_cmd(uint64_t devid, BlockBackend *blk, uint64_t gp_addr,
                     uint64_t static_off)
{
    VblkReq req;
    VblkSector sector;
    uint64_t off = 0;
    g_autofree char *buf = NULL;
    uint8_t ret = VBLK_RET_FAILED;
    int r;
    MemTxResult dma_result;

    dma_result = dma_memory_read(&address_space_memory, gp_addr,
                                 &req, sizeof(req), MEMTXATTRS_UNSPECIFIED);
    if (dma_result != MEMTX_OK) {
        warn_report("bdif vblk: gp_addr 0x%" HWADDR_PRIx " unreadable", gp_addr);
        goto out;
    }

    le2cpu_req(&req);

    if (req.sector.len != sizeof(sector)) {
        warn_report("bdif vblk: gp_addr 0x%" HWADDR_PRIx
                    " sector.len=%u != 16: sector{addr=0x%" PRIx64
                    ",len=%u} data{addr=0x%" PRIx64 ",len=%u,flags=0x%x}"
                    " retval{addr=0x%" PRIx64 ",len=%u}",
                    gp_addr, req.sector.len, req.sector.addr, req.sector.len,
                    req.data.addr, req.data.len, req.data.flags,
                    req.retval.addr, req.retval.len);
        goto out;
    }

    /* Read the vblk command */
    dma_result = dma_memory_read(&address_space_memory, req.sector.addr,
                                 &sector, sizeof(sector),
                                 MEMTXATTRS_UNSPECIFIED);
    if (dma_result != MEMTX_OK) {
        goto out;
    }
    le2cpu_sector(&sector);

    off = sector.sector * 512ULL + static_off;

    /* Sanity check that we're not allocating bogus sizes */
    if (req.data.len > 128 * MiB) {
        warn_report("bdif vblk: bogus data.len %u", req.data.len);
        goto out;
    }

    buf = g_malloc0(req.data.len);
    switch (req.data.flags) {
    case VBLK_DATA_FLAGS_READ:
        r = blk_pread(blk, off, req.data.len, buf, 0);
        trace_bdif_vblk_read(devid == DEVID_AUX ? "aux" : "root",
                             req.data.addr, off, req.data.len, r);
        if (r < 0) {
            warn_report("bdif vblk: read at off 0x%" PRIx64 " len %u failed: %d",
                        off, req.data.len, r);
            goto out;
        }
        dma_result = dma_memory_write(&address_space_memory, req.data.addr, buf,
                                      req.data.len, MEMTXATTRS_UNSPECIFIED);
        if (dma_result == MEMTX_OK) {
            ret = VBLK_RET_SUCCESS;
        } else {
            warn_report("bdif vblk: dma write to 0x%" PRIx64 " failed", req.data.addr);
        }
        break;
    case VBLK_DATA_FLAGS_WRITE:
        {
            g_autofree uint8_t *wbuf = g_malloc(req.data.len);

            dma_result = dma_memory_read(&address_space_memory, req.data.addr,
                                         wbuf, req.data.len, MEMTXATTRS_UNSPECIFIED);
            if (dma_result != MEMTX_OK) {
                warn_report("bdif vblk: write source read from 0x%" PRIx64
                            " failed", req.data.addr);
                goto out;
            }
            r = blk_pwrite(blk, off, req.data.len, wbuf, 0);
            trace_bdif_vblk_write(devid == DEVID_AUX ? "aux" : "root",
                                  req.data.addr, off, req.data.len, r);
            if (r < 0) {
                warn_report("bdif vblk: write at off 0x%" PRIx64 " len %u failed: %d",
                            off, req.data.len, r);
                goto out;
            }
            ret = VBLK_RET_SUCCESS;
        }
        break;
    default:
        warn_report("bdif vblk: unknown data.flags 0x%x at sector addr 0x%"
                    PRIx64 " (sector %u, len %u, retval addr 0x%" PRIx64 ")",
                    req.data.flags, req.sector.addr, sector.sector,
                    req.data.len, req.retval.addr);
        break;
    }

out:
    dma_memory_write(&address_space_memory, req.retval.addr, &ret, 1,
                     MEMTXATTRS_UNSPECIFIED);
}

static void bdif_write(void *opaque, hwaddr offset,
                       uint64_t value, unsigned size)
{
    VMAppleBdifState *s = opaque;
    uint64_t devid = (offset & REG_DEVID_MASK);

    trace_bdif_write(offset, size, value);

    if (devid == DEVID_USB && bdif_usb_get(s)) {
        bdif_usb_write(s, offset & ~REG_DEVID_MASK, value);
        return;
    }

    switch (offset & ~REG_DEVID_MASK) {
    case REG_CMD:
        switch (devid) {
        case DEVID_ROOT:
            vblk_cmd(devid, s->root, value, 0x0);
            break;
        case DEVID_AUX:
            vblk_cmd(devid, s->aux, value, 0x0);
            break;
        }
        break;
    }
}

static const MemoryRegionOps bdif_ops = {
    .read = bdif_read,
    .write = bdif_write,
    .endianness = DEVICE_NATIVE_ENDIAN,
    .valid = {
        .min_access_size = 1,
        .max_access_size = 8,
    },
    .impl = {
        .min_access_size = 1,
        .max_access_size = 8,
    },
};

static void bdif_realize(DeviceState *dev, Error **errp)
{
    VMAppleBdifState *s = VMAPPLE_BDIF(dev);
    Error *local_err = NULL;

    /* The qdev drive link comes attached with read permission only. ANS
     * drivers submit block writes (container and metadata updates) through
     * this device, and vblk_cmd() serves them, so claim write permission on
     * both disks. A back-end that refuses writes stays usable for reads. */
    if (s->aux) {
        if (blk_set_perm(s->aux, BLK_PERM_CONSISTENT_READ | BLK_PERM_WRITE,
                         BLK_PERM_ALL, &local_err) < 0) {
            warn_reportf_err(local_err, "bdif: aux disk stays read-only: ");
            local_err = NULL;
        }
    }
    if (s->root) {
        if (blk_set_perm(s->root, BLK_PERM_CONSISTENT_READ | BLK_PERM_WRITE,
                         BLK_PERM_ALL, &local_err) < 0) {
            warn_reportf_err(local_err, "bdif: root disk stays read-only: ");
            local_err = NULL;
        }
    }

    /* One output, for the USB channel; the machine connects it to its GIC (see
     * create_bdif). What a guest writes to REG_IRQ is Apple's own numbering of
     * the backdoor interface's sources, and how that maps onto the lines this
     * machine has is not known: AVPBooter names 1 for the USB channel and 3 for
     * the root one, and neither is a line anyone has observed ringing. So the
     * number is kept for the guest to read back and traced, and the line the
     * machine wires is chosen by the machine. Henge never rings one at all. */
    qdev_init_gpio_out_named(dev, &s->usb_irq_line, "usb-irq", 1);
    s->usb_irq_timer = timer_new_ms(QEMU_CLOCK_REALTIME,
                                    bdif_usb_irq_release, s);
}

static void bdif_init(Object *obj)
{
    VMAppleBdifState *s = VMAPPLE_BDIF(obj);

    s->frontend.opaque = s;
    s->frontend.deliver = bdif_usb_deliver;
    s->usb_q[0].done = s->usb_q[1].done = true;

    memory_region_init_io(&s->mmio, obj, &bdif_ops, obj,
                         "VMApple Backdoor Interface", VMAPPLE_BDIF_SIZE);
    sysbus_init_mmio(SYS_BUS_DEVICE(obj), &s->mmio);
}

static const Property bdif_properties[] = {
    DEFINE_PROP_DRIVE("aux", VMAppleBdifState, aux),
    DEFINE_PROP_DRIVE("root", VMAppleBdifState, root),
};

static void bdif_class_init(ObjectClass *klass, const void *data)
{
    DeviceClass *dc = DEVICE_CLASS(klass);

    dc->desc = "VMApple Backdoor Interface";
    dc->realize = bdif_realize;
    device_class_set_props(dc, bdif_properties);
}

static const TypeInfo bdif_info = {
    .name          = TYPE_VMAPPLE_BDIF,
    .parent        = TYPE_SYS_BUS_DEVICE,
    .instance_size = sizeof(VMAppleBdifState),
    .instance_init = bdif_init,
    .class_init    = bdif_class_init,
};

static void bdif_register_types(void)
{
    type_register_static(&bdif_info);
}

type_init(bdif_register_types)

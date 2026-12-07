/*
 * VMApple machine emulation
 *
 * Copyright © 2023 Amazon.com, Inc. or its affiliates. All Rights Reserved.
 *
 * This work is licensed under the terms of the GNU GPL, version 2 or later.
 * See the COPYING file in the top-level directory.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * VMApple is the device model that the macOS built-in hypervisor called
 * "Virtualization.framework" exposes to Apple Silicon macOS guests. The
 * machine model in this file implements the same device model in QEMU, but
 * does not use any code from Virtualization.Framework.
 */

#include "qemu/osdep.h"
#include <sys/time.h>
#include "qemu/bitops.h"
#include "qemu/cacheflush.h"
#include "qemu/cutils.h"
#include "qemu/datadir.h"
#include "qemu/error-report.h"
#include "qemu/guest-random.h"
#include "qemu/help-texts.h"
#include "qemu/log.h"
#include "qemu/module.h"
#include "qemu/option.h"
#include "qemu/units.h"
#include "monitor/qdev.h"
#include "chardev/char.h"
#include "hw/core/boards.h"
#include "hw/core/irq.h"
#include "hw/core/loader.h"
#include "hw/core/qdev-properties.h"
#include "hw/core/sysbus.h"
#include "hw/usb/usb.h"
#include "hw/arm/boot.h"
#include "hw/char/pl011.h"
#include "hw/intc/arm_gic.h"
#include "hw/intc/arm_gicv3_common.h"
#include "hw/misc/pvpanic.h"
#include "hw/pci-host/gpex.h"
#include "hw/usb/hcd-xhci-pci.h"
#include "hw/virtio/virtio-pci.h"
#include "hw/vmapple/vmapple.h"
#include "hw/vmapple/vusb.h"
#include "trace.h"
#include "net/net.h"
#include "qapi/error.h"
#include "qapi/visitor.h"
#include "qapi/qapi-visit-common.h"
#include "qobject/qlist.h"
#include "standard-headers/linux/input.h"
#include "system/reset.h"
#include "system/runstate.h"
#include "system/system.h"
#include "qemu/timer.h"
#include "target/arm/gtimer.h"
#include "target/arm/cpu.h"
#ifdef CONFIG_HVF
#include "system/hvf.h"
#include "system/hvf_int.h"
#include "target/arm/hvf_arm.h"
#endif

struct VMAppleMachineState {
    MachineState parent;

    Notifier machine_done;
    struct arm_boot_info bootinfo;
    const MemMapEntry *memmap;
    const int *irqmap;
    DeviceState *gic;
    DeviceState *cfg;
    DeviceState *pvpanic;
    Notifier powerdown_notifier;
    PCIBus *bus;
    MemoryRegion fw_mr;
    MemoryRegion ecam_alias;
    uint64_t uuid;
    char *tablet;
    /* The id of a chardev carrying the bridge that plays the USB host role for
     * the installer link; see hw/vmapple/vusb.c. */
    char *vusb_chardev;
    /*
     * Where there is no hypervisor to take the hand-off, the timer that
     * looks for it; see vmapple_handoff_poll.
     */
    QEMUTimer *handoff;
    /*
     * The rtc-select window at 0x30240000: its registers are plain storage
     * except the counter and the driver id; see create_rtc_select().
     */
    MemoryRegion rtc_select_mr;
    uint64_t rtc_select[8];
    /*
     * How far the machine answers upward from the RTC-select base. The device
     * maps VMAPPLE_RTC_SELECT_WINDOW_DEFAULT of that block by itself; this says
     * whether anything above that is answered too. 27.2.1's iBootStage2 reads a
     * word at 0x30260000 - 0x1c000 above the base - and nothing here answers it;
     * docs/RESTORE-ATTEMPT.md 38.14 and 38.15 carry the fault and the
     * instruction that took it.
     */
    uint32_t select_window;
    MemoryRegion select_tail_mr;
    /*
     * How much of the address space at VMAPPLE_CONFIG answers as memory. The
     * cfg device maps 0x10000 of it by itself (see create_cfg); this says
     * whether anything above that is answered too.
     */
    uint32_t cfg_window;
    MemoryRegion cfg_tail_mr;
    /*
     * Whether a display device is created at the APV-GFX and APV-IOSFC windows.
     * The front end that would be created there is a separate build option from
     * the machine itself (see the comment above create_gfx), so the machine has
     * to answer two questions the old code never asked: what to do in a binary
     * that contains no such device, and what to do when a caller asks for no
     * display device. The default is read off the binary at instance init, so a
     * command line written before this commit gets the device where the device
     * exists and an answered window where it does not.
     */
    bool gfx;
    /* Whether the caller named `gfx' at all: the default is read off the
     * binary, and the log says which of the two put the windows in inert.
     */
    bool gfx_asked;
    MemoryRegion gfx_inert_mr;
    MemoryRegion iosfc_inert_mr;
};

#define TYPE_VMAPPLE_MACHINE   MACHINE_TYPE_NAME("vmapple")
OBJECT_DECLARE_SIMPLE_TYPE(VMAppleMachineState, VMAPPLE_MACHINE)

/* Number of external interrupt lines to configure the GIC with */
#define NUM_IRQS 256

enum {
    VMAPPLE_FIRMWARE,
    VMAPPLE_CONFIG,
    VMAPPLE_MEM,
    VMAPPLE_GIC_DIST,
    VMAPPLE_GIC_REDIST,
    VMAPPLE_GICV2M,
    VMAPPLE_UART,
    VMAPPLE_RTC,
    VMAPPLE_PCIE,
    VMAPPLE_PCIE_MMIO,
    VMAPPLE_PCIE_ECAM,
    VMAPPLE_GPIO,
    VMAPPLE_PVPANIC,
    VMAPPLE_APV_GFX,
    VMAPPLE_APV_IOSFC,
    VMAPPLE_AES_1,
    VMAPPLE_AES_2,
    /* Not a device upstream maps: the window a guest reads to decide which RTC
     * driver to bind. Its absence is fatal; see create_rtc_select(). */
    VMAPPLE_RTC_SELECT,
    VMAPPLE_BDOOR,
    /* The USB channel of the backdoor interface, ringed when a submission it is
     * waiting on completes. Not a window in memory: this only carries an IRQ. */
    VMAPPLE_BDOOR_USB,
    VMAPPLE_MEMMAP_LAST,
};

static const MemMapEntry memmap[] = {
    [VMAPPLE_FIRMWARE] =           { 0x00100000, 0x00100000 },
    [VMAPPLE_CONFIG] =             { 0x00400000, 0x00010000 },

    [VMAPPLE_GIC_DIST] =           { 0x10000000, 0x00010000 },
    [VMAPPLE_GIC_REDIST] =         { 0x10010000, 0x00400000 },
    [VMAPPLE_GICV2M] =             { 0x1FFF0000, 0x00010000 },

    [VMAPPLE_UART] =               { 0x20010000, 0x00010000 },
    [VMAPPLE_RTC] =                { 0x20050000, 0x00001000 },
    [VMAPPLE_GPIO] =               { 0x20060000, 0x00001000 },
    [VMAPPLE_PVPANIC] =            { 0x20070000, 0x00000002 },
    [VMAPPLE_BDOOR] =              { 0x30000000, 0x00200000 },
    [VMAPPLE_APV_GFX] =            { 0x30200000, 0x00010000 },
    [VMAPPLE_APV_IOSFC] =          { 0x30210000, 0x00010000 },
    [VMAPPLE_AES_1] =              { 0x30220000, 0x00004000 },
    [VMAPPLE_AES_2] =              { 0x30230000, 0x00004000 },
    [VMAPPLE_RTC_SELECT] =         { 0x30240000, 0x00004000 },
    [VMAPPLE_PCIE_ECAM] =          { 0x40000000, 0x10000000 },
    [VMAPPLE_PCIE_MMIO] =          { 0x50000000, 0x1fff0000 },

    /* Actual RAM size depends on configuration */
    [VMAPPLE_MEM] =                { 0x70000000ULL, GiB},
};

static const int irqmap[] = {
    [VMAPPLE_UART] = 1,
    [VMAPPLE_RTC] = 2,
    [VMAPPLE_GPIO] = 0x5,
    [VMAPPLE_APV_IOSFC] = 0x10,
    [VMAPPLE_APV_GFX] = 0x11,
    [VMAPPLE_AES_1] = 0x12,
    [VMAPPLE_BDOOR_USB] = 0x13,
    [VMAPPLE_PCIE] = 0x20,
    [VMAPPLE_GICV2M] = 0x80
};

#define GPEX_NUM_IRQS 16

static void create_bdif(VMAppleMachineState *vms, MemoryRegion *mem)
{
    DeviceState *bdif, *vusb;
    SysBusDevice *bdif_sb;
    DriveInfo *di_aux = drive_get(IF_PFLASH, 0, 0);
    DriveInfo *di_root = drive_get(IF_PFLASH, 0, 1);

    if (!di_aux) {
        error_report("No AUX device. Please specify one as pflash drive.");
        exit(1);
    }

    if (!di_root) {
        /* Fall back to the first IF_VIRTIO device as root device */
        di_root = drive_get(IF_VIRTIO, 0, 0);
    }

    if (!di_root) {
        error_report("No root device. Please specify one as virtio drive.");
        exit(1);
    }

    /* The message engine of the USB device port, the link a restore runs over.
     * The boot ROM reaches it through BDIF's channel 0x00100000; its kernel gets
     * there through a virtio function instead. Made before BDIF so that BDIF,
     * which looks it up on first use, finds it. */
    vusb = qdev_new(TYPE_VMAPPLE_VUSB);
    if (vms->vusb_chardev) {
        Chardev *chr = qemu_chr_find(vms->vusb_chardev);

        if (!chr) {
            error_report("vusb-chardev: no chardev with id '%s'. Define one, "
                         "as in -chardev socket,id=vusb0,... "
                         "-machine vusb-chardev=vusb0",
                         vms->vusb_chardev);
            exit(1);
        }
        qdev_prop_set_chr(vusb, "chardev", chr);
    }
    sysbus_realize_and_unref(SYS_BUS_DEVICE(vusb), &error_fatal);

    /* PV backdoor device */
    bdif = qdev_new(TYPE_VMAPPLE_BDIF);
    bdif_sb = SYS_BUS_DEVICE(bdif);
    sysbus_mmio_map(bdif_sb, 0, vms->memmap[VMAPPLE_BDOOR].base);

    qdev_prop_set_drive(DEVICE(bdif), "aux", blk_by_legacy_dinfo(di_aux));
    qdev_prop_set_drive(DEVICE(bdif), "root", blk_by_legacy_dinfo(di_root));

    sysbus_realize_and_unref(bdif_sb, &error_fatal);

    /* The backdoor interface has no interrupt line in upstream's map, because
     * upstream's BDIF has no source that ring one: the block engine is polled
     * through the doorbell and there was nothing else until the USB channel.
     * This is the line that channel rings when a submission it was holding
     * completes (see bdif.c). */
    qdev_connect_gpio_out_named(bdif, "usb-irq", 0,
                                qdev_get_gpio_in(vms->gic,
                                                 vms->irqmap[VMAPPLE_BDOOR_USB]));
}

static void create_pvpanic(VMAppleMachineState *vms, MemoryRegion *mem)
{
    SysBusDevice *pvpanic;

    vms->pvpanic = qdev_new(TYPE_PVPANIC_MMIO_DEVICE);
    pvpanic = SYS_BUS_DEVICE(vms->pvpanic);
    sysbus_mmio_map(pvpanic, 0, vms->memmap[VMAPPLE_PVPANIC].base);

    sysbus_realize_and_unref(pvpanic, &error_fatal);
}

/* What the cfg device maps on its own: hw/vmapple/cfg.c's VMAPPLE_CFG_SIZE. */
#define VMAPPLE_CONFIG_WINDOW_DEFAULT 0x10000
/* How much of the rtc-select block the device itself maps; see
 * create_rtc_select(). */
#define VMAPPLE_RTC_SELECT_WINDOW_DEFAULT 0x4000

static bool create_cfg(VMAppleMachineState *vms, MemoryRegion *mem,
                       Error **errp)
{
    ERRP_GUARD();
    SysBusDevice *cfg;
    MachineState *machine = MACHINE(vms);
    uint32_t rnd = 1;

    vms->cfg = qdev_new(TYPE_VMAPPLE_CFG);
    cfg = SYS_BUS_DEVICE(vms->cfg);
    sysbus_mmio_map(cfg, 0, vms->memmap[VMAPPLE_CONFIG].base);

    qemu_guest_getrandom_nofail(&rnd, sizeof(rnd));

    qdev_prop_set_uint32(vms->cfg, "nr-cpus", machine->smp.cpus);
    qdev_prop_set_uint64(vms->cfg, "ecid", vms->uuid);
    qdev_prop_set_uint64(vms->cfg, "ram-size", machine->ram_size);
    qdev_prop_set_uint32(vms->cfg, "rnd", rnd);

    if (!sysbus_realize_and_unref(cfg, errp)) {
        error_prepend(errp, "Error creating vmapple cfg device: ");
        return false;
    }

    /*
     * The guest's own map of this window is bigger than ours. 27.2.1's
     * iBootStage2 (iBoot-20457.41.3) places an execute-never, EL0-only region
     * of exactly 1 MiB at this base: it maps the page at the head of that
     * window and the page at its tail, keeps the tail address in its image (at
     * guest physical 0x70132ce0: 0x4ffff8, and at 0x70132ce8: 0x500000), and
     * then writes the last word of it. Our cfg page stops at base + 0x10000,
     * so that write lands in the hole between the config window and the GIC
     * distributor. The result is a data abort whose syndrome is a synchronous
     * external abort (ESR 0x92000050, FSR 0xa10: the translation completed and
     * the address it produced is what nothing answers), and then a panic. See
     * docs/RESTORE-ATTEMPT.md for the measurement.
     *
     * So say here how far the window answers, and answer the rest of it with
     * memory. The default, 0x10000, is what every run before this had.
     */
    if (vms->cfg_window < VMAPPLE_CONFIG_WINDOW_DEFAULT) {
        error_setg(errp, "cfg-window 0x%x is smaller than the %d KiB the cfg "
                   "device maps by itself", vms->cfg_window,
                   VMAPPLE_CONFIG_WINDOW_DEFAULT / 1024);
        return false;
    }
    if (vms->memmap[VMAPPLE_CONFIG].base + vms->cfg_window >
        vms->memmap[VMAPPLE_GIC_DIST].base) {
        error_setg(errp, "cfg-window 0x%x at 0x%" HWADDR_PRIx " would reach the "
                   "GIC distributor at 0x%" HWADDR_PRIx,
                   vms->cfg_window, vms->memmap[VMAPPLE_CONFIG].base,
                   vms->memmap[VMAPPLE_GIC_DIST].base);
        return false;
    }
    if (vms->cfg_window > VMAPPLE_CONFIG_WINDOW_DEFAULT) {
        uint64_t tail = vms->cfg_window - VMAPPLE_CONFIG_WINDOW_DEFAULT;

        /*
         * owner NULL, deliberately: this QEMU's memory_region_register_ram()
         * casts the owner with DEVICE(), so a machine is not an acceptable
         * owner (measured: passing OBJECT(vms) aborts at qdev.h:78 with
         * "Object ... is not an instance of type device", and the run dies
         * before the guest runs a single instruction). NULL is the documented
         * alternative, the one vmstate_register_ram_global() itself passes, and
         * it says what is true here: no device owns this RAM, the machine put
         * it in the address space.
         */
        memory_region_init_ram(&vms->cfg_tail_mr, NULL,
                               "vmapple.cfg.tail", tail, &error_fatal);
        memory_region_add_subregion(mem,
            vms->memmap[VMAPPLE_CONFIG].base + VMAPPLE_CONFIG_WINDOW_DEFAULT,
            &vms->cfg_tail_mr);
        warn_report("vmapple: the config window at 0x%" HWADDR_PRIx " answers "
                    "0x%x bytes, of which 0x%x past the cfg device's own page "
                    "is backed by memory", vms->memmap[VMAPPLE_CONFIG].base,
                    vms->cfg_window, (uint32_t) tail);
    }

    return true;
}

/*
 * The QOM type create_gfx instantiates.
 *
 * hw/display/meson.build compiles the apple-gfx sources only when meson's `pvg`
 * dependency resolves, which means only when configure was given --enable-pvg
 * and a reims-vgpu dist tree was on PKG_CONFIG_PATH. The machine used to be
 * gated by that same dependency: hw/vmapple/Kconfig said `depends on MAC_PVG`,
 * following "hw/vmapple: build the machine only when apple-gfx is available"
 * in the fork this series sits on, and macos-style Kconfig selected
 * MAC_PVG_MMIO unconditionally on top of that. Kconfig and meson answer two
 * different questions - whether the machine is in the binary, and whether the
 * front end is - and a machine that assumes the second from the first has no
 * way to say which it got. qdev_new() accepts any name, so a binary with the
 * machine and without the front end used to reach sysbus_realize_and_unref()
 * and abort there with "device 'apple-gfx-mmio' not found", before the
 * firmware was loaded and with no word about the build that produced it.
 *
 * Ask QOM instead. object_class_by_name() is the same call vmapple_set_tablet()
 * uses to decide whether a name names a USB device, and its answer comes from
 * the binary rather than from a flag the build may or may not have set.
 */
#define VMAPPLE_GFX_TYPE "apple-gfx-mmio"

/*
 * What "no display device" means here: back both windows with memory and wire
 * nothing to them. The windows stay answered because the guest's own device
 * tree declares addresses there; leaving them as holes is the failure this
 * machine has already met twice, once below the config page (cfg-window) and
 * once above the RTC-select block (select-window), both times as a synchronous
 * external abort taken by iBootStage2 and then a panic.
 *
 * What is not claimed: that zero is what the device would have answered. Its
 * register file is not modelled here. Nor does anything record whether a guest
 * touches these windows at all when no device is behind them, because an inert
 * window answers silently - unlike a hole, it leaves no unassigned-access line
 * in the log. Separating "nobody probes them" from "somebody probes them and
 * gets zero" needs a census of accesses, which is not this.
 */
static void create_gfx_inert(VMAppleMachineState *vms, MemoryRegion *mem,
                             bool asked_off)
{
    memory_region_init_ram(&vms->gfx_inert_mr, NULL, "vmapple.gfx.inert",
                           vms->memmap[VMAPPLE_APV_GFX].size, &error_fatal);
    memory_region_init_ram(&vms->iosfc_inert_mr, NULL, "vmapple.iosfc.inert",
                           vms->memmap[VMAPPLE_APV_IOSFC].size, &error_fatal);
    memory_region_add_subregion(mem, vms->memmap[VMAPPLE_APV_GFX].base,
                                &vms->gfx_inert_mr);
    memory_region_add_subregion(mem, vms->memmap[VMAPPLE_APV_IOSFC].base,
                                &vms->iosfc_inert_mr);
    warn_report("vmapple: %s: no device realizes at 0x%" HWADDR_PRIx
                " (%d KiB) or 0x%" HWADDR_PRIx " (%d KiB): both windows are "
                "zeroed memory, and neither irq %d nor irq %d is wired",
                asked_off ? "gfx asked off"
                          : "this binary has no apple-gfx-mmio type",
                vms->memmap[VMAPPLE_APV_GFX].base,
                (int) (vms->memmap[VMAPPLE_APV_GFX].size / KiB),
                vms->memmap[VMAPPLE_APV_IOSFC].base,
                (int) (vms->memmap[VMAPPLE_APV_IOSFC].size / KiB),
                vms->irqmap[VMAPPLE_APV_GFX], vms->irqmap[VMAPPLE_APV_IOSFC]);
}

static bool create_gfx(VMAppleMachineState *vms, MemoryRegion *mem,
                       Error **errp)
{
    int irq_gfx = vms->irqmap[VMAPPLE_APV_GFX];
    int irq_iosfc = vms->irqmap[VMAPPLE_APV_IOSFC];
    bool have_front_end = object_class_by_name(VMAPPLE_GFX_TYPE) != NULL;
    SysBusDevice *gfx;

    if (!vms->gfx) {
        create_gfx_inert(vms, mem, vms->gfx_asked);
        return true;
    }

    if (!have_front_end) {
        error_setg(errp, "this binary has no QOM type '%s': the display front "
                   "end is compiled only when the build resolves the pvg "
                   "dependency, which means --enable-pvg and a reims-vgpu dist "
                   "tree on PKG_CONFIG_PATH. The windows can be left answered "
                   "with -machine vmapple,gfx=off", VMAPPLE_GFX_TYPE);
        return false;
    }

    gfx = SYS_BUS_DEVICE(qdev_new(VMAPPLE_GFX_TYPE));
    sysbus_mmio_map(gfx, 0, vms->memmap[VMAPPLE_APV_GFX].base);
    sysbus_mmio_map(gfx, 1, vms->memmap[VMAPPLE_APV_IOSFC].base);
    sysbus_connect_irq(gfx, 0, qdev_get_gpio_in(vms->gic, irq_gfx));
    sysbus_connect_irq(gfx, 1, qdev_get_gpio_in(vms->gic, irq_iosfc));
    if (!sysbus_realize_and_unref(gfx, errp)) {
        return false;
    }

    return true;
}

static void create_aes(VMAppleMachineState *vms, MemoryRegion *mem)
{
    int irq = vms->irqmap[VMAPPLE_AES_1];
    SysBusDevice *aes;

    aes = SYS_BUS_DEVICE(qdev_new(TYPE_APPLE_AES));
    sysbus_mmio_map(aes, 0, vms->memmap[VMAPPLE_AES_1].base);
    sysbus_mmio_map(aes, 1, vms->memmap[VMAPPLE_AES_2].base);
    sysbus_connect_irq(aes, 0, qdev_get_gpio_in(vms->gic, irq));
    sysbus_realize_and_unref(aes, &error_fatal);
}

static int arm_gic_ppi_index(int cpu_nr, int ppi_index)
{
    return NUM_IRQS + cpu_nr * GIC_INTERNAL + ppi_index;
}

static void create_gic(VMAppleMachineState *vms, MemoryRegion *mem)
{
    MachineState *ms = MACHINE(vms);
    /* We create a standalone GIC */
    SysBusDevice *gicbusdev;
    QList *redist_region_count;
    int i;
    unsigned int smp_cpus = ms->smp.cpus;

    vms->gic = qdev_new(gicv3_class_name());
    qdev_prop_set_uint32(vms->gic, "revision", 3);
    qdev_prop_set_uint32(vms->gic, "num-cpu", smp_cpus);
    /*
     * Note that the num-irq property counts both internal and external
     * interrupts; there are always 32 of the former (mandated by GIC spec).
     */
    qdev_prop_set_uint32(vms->gic, "num-irq", NUM_IRQS + 32);

    uint32_t redist0_capacity =
                vms->memmap[VMAPPLE_GIC_REDIST].size / GICV3_REDIST_SIZE;
    uint32_t redist0_count = MIN(smp_cpus, redist0_capacity);

    redist_region_count = qlist_new();
    qlist_append_int(redist_region_count, redist0_count);
    qdev_prop_set_array(vms->gic, "redist-region-count", redist_region_count);

    gicbusdev = SYS_BUS_DEVICE(vms->gic);
    sysbus_realize_and_unref(gicbusdev, &error_fatal);
    sysbus_mmio_map(gicbusdev, 0, vms->memmap[VMAPPLE_GIC_DIST].base);
    sysbus_mmio_map(gicbusdev, 1, vms->memmap[VMAPPLE_GIC_REDIST].base);

    /*
     * Wire the outputs from each CPU's generic timer and the GICv3
     * maintenance interrupt signal to the appropriate GIC PPI inputs,
     * and the GIC's IRQ/FIQ/VIRQ/VFIQ interrupt outputs to the CPU's inputs.
     */
    for (i = 0; i < smp_cpus; i++) {
        DeviceState *cpudev = DEVICE(qemu_get_cpu(i));

        /* Map the virt timer to PPI 27 */
        qdev_connect_gpio_out(cpudev, GTIMER_VIRT,
                              qdev_get_gpio_in(vms->gic,
                                               arm_gic_ppi_index(i, 27)));

        /* Map the GIC IRQ and FIQ lines to CPU */
        sysbus_connect_irq(gicbusdev, i, qdev_get_gpio_in(cpudev, ARM_CPU_IRQ));
        sysbus_connect_irq(gicbusdev, i + smp_cpus,
                           qdev_get_gpio_in(cpudev, ARM_CPU_FIQ));
    }
}

#define NUM_GICV2M_SPIS       128

static void create_gicv2m(VMAppleMachineState *vms)
{
    int i;
    int irq = vms->irqmap[VMAPPLE_GICV2M];
    DeviceState *dev;

    dev = qdev_new("arm-gicv2m");
    qdev_prop_set_uint32(dev, "base-spi", irq);
    qdev_prop_set_uint32(dev, "num-spi", NUM_GICV2M_SPIS);
    qdev_prop_set_uint32(dev, "macos-compat", 1);
    sysbus_realize_and_unref(SYS_BUS_DEVICE(dev), &error_fatal);
    sysbus_mmio_map(SYS_BUS_DEVICE(dev), 0, vms->memmap[VMAPPLE_GICV2M].base);

    for (i = 0; i < NUM_GICV2M_SPIS; i++) {
        sysbus_connect_irq(SYS_BUS_DEVICE(dev), i,
                           qdev_get_gpio_in(vms->gic, irq + i));
    }
}

static void create_uart(const VMAppleMachineState *vms, int uart,
                        MemoryRegion *mem, Chardev *chr)
{
    hwaddr base = vms->memmap[uart].base;
    int irq = vms->irqmap[uart];
    DeviceState *dev = qdev_new(TYPE_PL011);
    SysBusDevice *s = SYS_BUS_DEVICE(dev);

    qdev_prop_set_chr(dev, "chardev", chr);
    sysbus_realize_and_unref(SYS_BUS_DEVICE(dev), &error_fatal);
    memory_region_add_subregion(mem, base,
                                sysbus_mmio_get_region(s, 0));
    sysbus_connect_irq(s, 0, qdev_get_gpio_in(vms->gic, irq));
}

static void create_rtc(const VMAppleMachineState *vms)
{
    hwaddr base = vms->memmap[VMAPPLE_RTC].base;
    int irq = vms->irqmap[VMAPPLE_RTC];

    sysbus_create_simple("pl031", base, qdev_get_gpio_in(vms->gic, irq));
}

/*
 * The window a guest reads to pick between the PL031 above and Apple's own
 * virtual RTC.
 *
 * Upstream's map stops at the second AES engine at 0x3023ffff, and nothing
 * answers the window just past it - which is not a quiet omission. Firmware
 * from a Sonoma-era IPSW reads 0x30240040 during the second boot stage and
 * takes a data abort into an iBoot panic when nothing is there (measured here:
 * the abort and its far are quoted in docs/RESTORE-ATTEMPT.md), so no guest of
 * that era boots a restore ramdisk on this machine at all.
 *
 * What it reads there selects the driver: 0xf001 says "the PL031 is the clock",
 * which is the one create_rtc() instantiates, and anything else points the
 * guest at Apple's virtual RTC instead. The rest of the window is what that
 * virtual RTC's kernel driver uses: a 64-bit microsecond counter at +0 (unix
 * time; the wall clock is that counter plus an offset the guest keeps in NVRAM
 * under "AvpRtc", which is absent until the guest sets its clock), plain storage
 * at +0x18 for the enable bit, +0x20 for interrupt control and +0x38 for the
 * alarm. Nothing here times anything or raises an interrupt: what has been seen
 * of the firmware's use is reading these back. Henge's model does the same
 * thing, which is the other place this set of answers has been observed to work.
 */
#define RTC_SELECT_COUNTER      0x00
#define RTC_SELECT_ENABLE       0x18
#define RTC_SELECT_INT_CTRL     0x20
#define RTC_SELECT_ALARM        0x38
/* The answer that points the guest at the PL031 rather than at avp-rtc. */
#define RTC_SELECT_IS_PL031     0xf001

static uint64_t rtc_select_read(void *opaque, hwaddr off, unsigned size)
{
    VMAppleMachineState *vms = opaque;

    if (off == 0x40) {
        return RTC_SELECT_IS_PL031;
    }
    if (off < 0x40 && !(off & 7) && off) {
        return vms->rtc_select[off / 8];
    }
    if (off == RTC_SELECT_COUNTER || off == RTC_SELECT_COUNTER + 4) {
        /* GLib's clock, in microseconds since the epoch - what this counter is. */
        uint64_t us = (uint64_t) g_get_real_time();

        if (off) {
            return us >> 32;
        }
        return size == 4 ? (uint32_t) us : us;
    }

    trace_vmapple_rtc_select_read(off, size);
    return 0;
}

static void rtc_select_write(void *opaque, hwaddr off, uint64_t val,
                             unsigned size)
{
    VMAppleMachineState *vms = opaque;

    if (off && off < 0x40 && !(off & 7)) {
        vms->rtc_select[off / 8] = val;
        return;
    }
    trace_vmapple_rtc_select_write(off, val, size);
}

static const MemoryRegionOps rtc_select_ops = {
    .read = rtc_select_read,
    .write = rtc_select_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = {
        .min_access_size = 1,
        .max_access_size = 8,
    },
    .impl = {
        .min_access_size = 4,
        .max_access_size = 8,
    },
};

static void create_rtc_select(VMAppleMachineState *vms, MemoryRegion *sysmem)
{
    hwaddr base = vms->memmap[VMAPPLE_RTC_SELECT].base;

    memory_region_init_io(&vms->rtc_select_mr, OBJECT(vms), &rtc_select_ops,
                          vms, "vmapple-rtc-select",
                          vms->memmap[VMAPPLE_RTC_SELECT].size);
    memory_region_add_subregion(sysmem, base, &vms->rtc_select_mr);

    /*
     * The device answers 0x4000 of a block the guest believes is bigger.
     * iBootStage2 from 27.2.1 puts 0x30260000 in a register with one mov and
     * loads a 4-byte tag from it - a tag it compares against 0x63747272, before
     * reading a small record at 0x30260004 - so it is asking 0x1c000 above a
     * base this machine answers for 0x4000. Nothing answers that read, which is
     * a synchronous external abort (esr 0x92000010, DFSC 0x10) and then an
     * iBoot panic; the machine's own unassigned-access line names the address.
     *
     * So say here how far that block answers, and answer the rest with memory.
     * What belongs at those addresses is not known: neither Apple vma2macosap
     * device tree, 14.6.1's or 27.2.1's, declares any node with a reg in
     * 0x3024xxxx-0x3027xxxx at all. A zero-filled window is therefore offered
     * as an observation and not as a device model - the guest will read tag 0,
     * fail its compare, and take the branch away from this read. What it does on
     * that branch is the measurement, and "the fault went away" is not by itself
     * a result.
     *
     * What is deliberately NOT done is widening the device's own region: its ops
     * index uint64_t rtc_select[8], so an offset of 0x1c000 into a 0x4000 page
     * backed by eight words would be a hole of another kind. The device page
     * stays exactly as it was; what lies past it is separate memory, owned by no
     * device (owner NULL, for the reason recorded under cfg-window).
     */
    if (vms->select_window > VMAPPLE_RTC_SELECT_WINDOW_DEFAULT) {
        uint64_t tail = vms->select_window - VMAPPLE_RTC_SELECT_WINDOW_DEFAULT;

        if (base + vms->select_window > vms->memmap[VMAPPLE_PCIE_ECAM].base) {
            error_setg(&error_fatal, "select-window 0x%x at 0x%" HWADDR_PRIx
                       " would reach the PCIe ECAM at 0x%" HWADDR_PRIx,
                       vms->select_window, base,
                       vms->memmap[VMAPPLE_PCIE_ECAM].base);
            return;
        }
        memory_region_init_ram(&vms->select_tail_mr, NULL,
                               "vmapple.rtc-select.tail", tail, &error_fatal);
        memory_region_add_subregion(sysmem,
            base + VMAPPLE_RTC_SELECT_WINDOW_DEFAULT, &vms->select_tail_mr);
        warn_report("vmapple: the rtc-select block at 0x%" HWADDR_PRIx " "
                    "answers 0x%x bytes, of which 0x%x past the device's own "
                    "page is backed by memory and reads zero until the guest "
                    "writes it", base, vms->select_window, (uint32_t) tail);
    }
}

static DeviceState *gpio_key_dev;
static void vmapple_powerdown_req(Notifier *n, void *opaque)
{
    /* use gpio Pin 3 for power button event */
    qemu_set_irq(qdev_get_gpio_in(gpio_key_dev, 0), 1);
}

static void create_gpio_devices(const VMAppleMachineState *vms, int gpio,
                                MemoryRegion *mem)
{
    DeviceState *pl061_dev;
    hwaddr base = vms->memmap[gpio].base;
    int irq = vms->irqmap[gpio];
    SysBusDevice *s;

    pl061_dev = qdev_new("pl061");
    /* Pull lines down to 0 if not driven by the PL061 */
    qdev_prop_set_uint8(pl061_dev, "pullups", 0);
    qdev_prop_set_uint8(pl061_dev, "pulldowns", 0xff);
    s = SYS_BUS_DEVICE(pl061_dev);
    sysbus_realize_and_unref(s, &error_fatal);
    memory_region_add_subregion(mem, base, sysbus_mmio_get_region(s, 0));
    sysbus_connect_irq(s, 0, qdev_get_gpio_in(vms->gic, irq));
    gpio_key_dev = sysbus_create_simple("gpio-key", -1,
                                        qdev_get_gpio_in(pl061_dev, 3));
}

static void vmapple_firmware_init(VMAppleMachineState *vms,
                                  MemoryRegion *sysmem)
{
    hwaddr size = vms->memmap[VMAPPLE_FIRMWARE].size;
    hwaddr base = vms->memmap[VMAPPLE_FIRMWARE].base;
    const char *bios_name;
    int image_size;
    char *fname;

    bios_name = MACHINE(vms)->firmware;
    if (!bios_name) {
        error_report("No firmware specified");
        exit(1);
    }

    fname = qemu_find_file(QEMU_FILE_TYPE_BIOS, bios_name);
    if (!fname) {
        error_report("Could not find ROM image '%s'", bios_name);
        exit(1);
    }

    memory_region_init_ram(&vms->fw_mr, NULL, "firmware", size, &error_fatal);
    image_size = load_image_mr(fname, &vms->fw_mr);

    g_free(fname);
    if (image_size < 0) {
        error_report("Could not load ROM image '%s'", bios_name);
        exit(1);
    }

    memory_region_add_subregion(get_system_memory(), base, &vms->fw_mr);
}

static uint64_t pcie_hole_probe_read(void *opaque, hwaddr addr, unsigned size)
{
    trace_vmapple_pcie_hole_probe(addr + 0x30280000, size, ~0ull);
    return ~0ull;
}

static void pcie_hole_probe_write(void *opaque, hwaddr addr, uint64_t val,
                                  unsigned size)
{
    trace_vmapple_pcie_hole_probe(addr + 0x30280000, size, val);
}

static void create_pcie(VMAppleMachineState *vms)
{
    hwaddr base_mmio = vms->memmap[VMAPPLE_PCIE_MMIO].base;
    hwaddr size_mmio = vms->memmap[VMAPPLE_PCIE_MMIO].size;
    hwaddr base_ecam = vms->memmap[VMAPPLE_PCIE_ECAM].base;
    hwaddr size_ecam = vms->memmap[VMAPPLE_PCIE_ECAM].size;
    int irq = vms->irqmap[VMAPPLE_PCIE];
    MemoryRegion *mmio_alias;
    MemoryRegion *mmio_reg;
    MemoryRegion *ecam_reg;
    DeviceState *dev;
    int i;
    PCIHostState *pci;
    DeviceState *usb_controller;
    USBBus *usb_bus;

    dev = qdev_new(TYPE_GPEX_HOST);
    qdev_prop_set_uint32(dev, "num-irqs", GPEX_NUM_IRQS);
    sysbus_realize_and_unref(SYS_BUS_DEVICE(dev), &error_fatal);

    /*
     * DIAGNOSTIC (not part of the machine): catch every access to the address
     * space between the last device window below PCIe and QEMU's ECAM base,
     * i.e. [0x30280000, 0x40000000). Why this matters: Apple's own device tree
     * says the PCIe host's registers are <reg 0x30000000 + 0x10000000> in the
     * address space of its parent (arm-io), and that parent has
     * `ranges = <0 0x10000000 0x70000000>` - so the CPU address is 0x40000000,
     * which is exactly where this machine maps ECAM. If some firmware or driver
     * used the node's own #reg without that translation it would poke at
     * 0x30000000 (BDIF) and at these otherwise-empty addresses; a scan of buses
     * 2..8 of ECAM from such a base lands here. Reads answer all-ones, writes
     * are dropped, and every hit is traced, so the run log says whether the
     * guest looked for a PCI bus anywhere but the right place.
     */
    {
        MemoryRegion *probe = g_new0(MemoryRegion, 1);
        static const MemoryRegionOps probe_ops = {
            .read = pcie_hole_probe_read,
            .write = pcie_hole_probe_write,
            .impl.min_access_size = 1, .impl.max_access_size = 8,
            .valid.min_access_size = 1, .valid.max_access_size = 8,
            .endianness = DEVICE_LITTLE_ENDIAN,
        };
        memory_region_init_io(probe, OBJECT(dev), &probe_ops, dev,
                              "vmapple-pcie-hole-probe",
                              base_ecam - 0x30280000);
        memory_region_add_subregion(get_system_memory(), 0x30280000, probe);
    }

    /* Map only the first size_ecam bytes of ECAM space */
    ecam_reg = sysbus_mmio_get_region(SYS_BUS_DEVICE(dev), 0);
    memory_region_init_alias(&vms->ecam_alias, OBJECT(dev), "pcie-ecam",
                             ecam_reg, 0, size_ecam);
    memory_region_add_subregion(get_system_memory(), base_ecam,
                                &vms->ecam_alias);

    /*
     * Map the MMIO window from [0x50000000-0x7fff0000] in PCI space into
     * system address space at [0x50000000-0x7fff0000].
     */
    mmio_alias = g_new0(MemoryRegion, 1);
    mmio_reg = sysbus_mmio_get_region(SYS_BUS_DEVICE(dev), 1);
    memory_region_init_alias(mmio_alias, OBJECT(dev), "pcie-mmio",
                             mmio_reg, base_mmio, size_mmio);
    memory_region_add_subregion(get_system_memory(), base_mmio, mmio_alias);

    for (i = 0; i < GPEX_NUM_IRQS; i++) {
        sysbus_connect_irq(SYS_BUS_DEVICE(dev), i,
                           qdev_get_gpio_in(vms->gic, irq + i));
        gpex_set_irq_num(GPEX_HOST(dev), i, irq + i);
    }

    pci = PCI_HOST_BRIDGE(dev);
    vms->bus = pci->bus;
    g_assert(vms->bus);

    while ((dev = qemu_create_nic_device("virtio-net-pci", true, NULL))) {
        qdev_realize_and_unref(dev, BUS(vms->bus), &error_fatal);
    }

    if (defaults_enabled()) {
        usb_controller = qdev_new(TYPE_QEMU_XHCI);
        qdev_realize_and_unref(usb_controller, BUS(pci->bus), &error_fatal);

        usb_bus = USB_BUS(object_resolve_type_unambiguous(TYPE_USB_BUS,
                                                          &error_fatal));
        usb_create_simple(usb_bus, "usb-kbd");
        /* The user names the tablet, which may not realize on its own. */
        usb_realize_and_unref(USB_DEVICE(qdev_new(vms->tablet)), usb_bus,
                              &error_fatal);
    }
}

/*
 * macOS 14 and later need two changes to the kernel's memory to boot here,
 * made when iBoot enters the kernel. From reset, RAM is not executable: each
 * page iBoot runs becomes executable on its first instruction fetch, until a
 * fetch lands in the kernel's memory with x0 at the boot arguments. Only the
 * boot CPU runs then. The changes leave macOS 13 as it was.
 */

/* A host pointer to [pa, pa + len), if guest RAM holds all of it. */
static uint8_t *vmapple_ram(VMAppleMachineState *vms, uint64_t pa,
                            uint64_t len)
{
    MachineState *ms = MACHINE(vms);
    uint64_t off = pa - vms->memmap[VMAPPLE_MEM].base;

    if (pa < vms->memmap[VMAPPLE_MEM].base || off > ms->ram_size ||
        len > ms->ram_size - off) {
        return NULL;
    }
    return (uint8_t *)memory_region_get_ram_ptr(ms->ram) + off;
}

/*
 * Hypervisor.framework fails the kernel's pointer authentication hypercalls,
 * and from macOS 14 on the kernel spins on each failure with
 * "hvc #0; cbnz x0, .". Take out the spins: the kernel then runs on the
 * firmware's keys, as macOS 13's does.
 */
static unsigned vmapple_skip_pac_waits(uint8_t *mem, uint64_t size)
{
    unsigned sites = 0;

    for (uint64_t off = 4; off + 4 <= size; off += 4) {
        if (ldl_le_p(mem + off) == 0xb5000000 &&      /* cbnz x0, . */
            ldl_le_p(mem + off - 4) == 0xd4000002) {  /* hvc #0 */
            stl_le_p(mem + off, 0xd503201f);          /* nop */
            flush_idcache_range((uintptr_t)mem + off, (uintptr_t)mem + off,
                                4);
            sites++;
        }
    }
    return sites;
}

/*
 * A device tree node: a property count, a child count, its properties, then
 * its children. A property is a 32-byte name, a 32-bit length whose top bit
 * is a flag, and its value, padded to 4 bytes.
 */
static const struct QEMU_PACKED {
    uint32_t props, children;
    struct QEMU_PACKED {
        char name[32];
        uint32_t len;
        char value[12];
    } name;
    struct QEMU_PACKED {
        char name[32];
        uint32_t len, value;
    } no_sep;
} vmapple_filesystems = {
    const_le32(2), 0,
    { "name", const_le32(12), "filesystems" },
    { "DoNotUseSEP", const_le32(4), const_le32(1) },
};

/*
 * The machine has no Secure Enclave, and from macOS 15 on APFS panics on the
 * unencrypted data volume unless the device tree has /filesystems/DoNotUseSEP.
 * If the tree has no /filesystems, append that node as the root's last child,
 * in the zeroes that pad the tree to its last 16 KiB page, and cover it with
 * the tree's length in the boot arguments.
 */
static const char *vmapple_no_sep(VMAppleMachineState *vms, uint8_t *args)
{
    /* deviceTreeP - virtBase + physBase, and deviceTreeLength */
    uint64_t pa = ldq_le_p(args + 0x60) - ldq_le_p(args + 8) +
                  ldq_le_p(args + 16);
    uint64_t len = ldl_le_p(args + 0x68), end = 0, nodes, props;
    uint64_t room = ROUND_UP(pa + len, 16 * KiB) - pa;
    uint64_t size = sizeof(vmapple_filesystems);
    uint8_t *dt = vmapple_ram(vms, pa, room);

    if (!dt) {
        return "the boot arguments' tree span is not RAM this machine has";
    }
    /* The tree's end: its nodes come in order, each before its children */
    for (nodes = 1; nodes; nodes--) {
        if (end + 8 > len) {
            return "the tree's own node walk runs off its length";
        }
        props = ldl_le_p(dt + end);
        nodes += ldl_le_p(dt + end + 4);
        for (end += 8; props; props--) {
            if (end + 36 > len) {
                return "the tree's own node walk stops on a property";
            }
            end += 36 + ROUND_UP(ldl_le_p(dt + end + 32) & INT32_MAX, 4);
        }
    }
    if (end + size > room) {
        return "the zeroes past the tree are too small for the node";
    }
    if (!buffer_is_zero(dt + end, size)) {
        return "the space past the tree is not free: something is already there";
    }
    if (memmem(dt, end, &vmapple_filesystems.name,
               sizeof(vmapple_filesystems.name))) {
        return "the tree already has a /filesystems node";
    }
    memcpy(dt + end, &vmapple_filesystems, size);
    stl_le_p(dt + 4, ldl_le_p(dt + 4) + 1);
    stl_le_p(args + 0x68, MAX(len, end + size));
    return NULL;
}

/*
 * The restore's own device tree describes the virtual USB device with four NCM
 * properties - ncm-self-name, ncm-self-name-unit, ncm-interrupt-ep-disabled and
 * ncm-control-ecid-mac - and not the one that lets the driver configure, and so
 * enable, a network interface of its own: ncm-self-configure. That matters
 * because the NCM driver raises its link only when both bits of its state word
 * are set, one by the USB alternate setting and one by IOKit calling enable()
 * on the published interface (docs/RESTORE-ATTEMPT.md, "what link-up actually
 * requires"): with nothing in the guest publishing and enabling that interface,
 * the second bit never arrives and every frame the host writes into a receive
 * buffer the guest posted is dropped without a trace, which is exactly what a
 * restore run looks like from the host.
 *
 * A property is a 32-byte name, so this is done by renaming a property the
 * restore does not need into the one it lacks: both names fit in the field, the
 * value is already 1, and the tree's size, structure and length in the boot
 * arguments are untouched. Doing it to the tree in memory rather than to the
 * tree the guest was sent is the lesson of vmapple_no_sep(): they are not the
 * same bytes, and the copy in memory is the one XNU reads.
 */
#define VMAPPLE_NCM_NEED "ncm-self-configure"
#define VMAPPLE_NCM_GIVE "ncm-control-ecid-mac"

/*
 * Where to look, and why not everywhere.
 *
 * The padded property record has been found in two kinds of place. The stream
 * the firmware builds moves about between boots - gpa 0x78e6b6bc, 0x789bb6b0
 * and 0x77f2b6bc in runs 73, 75 and 76 - and there is one copy of it in the
 * kernelcache's strings, which is a C string and never matches a search for a
 * name padded to its full 32 bytes. The other is a copy high in memory, at
 * 0x8ec0ab28 in both runs that looked there: and that one is what matters,
 * because renaming only the firmware's stream changed nothing at all (run 73)
 * while renaming both brought the link up (run 75).
 *
 * Searching spans of 80 and 64 MiB costs a fraction of a second. Searching all
 * of guest memory cost 30-37 s, once per run, with the main loop held - and it
 * runs while the guest is booting the ramdisk whose USB driver has been seen to
 * give up when the emulator goes quiet for long (run 60), which is the most
 * likely reason run 76 never presented its NCM interface. MBOOT_NCM_SCAN_ALL=1
 * asks for the slow version; that is how the two spans were found.
 */
static const struct {
    uint64_t from, to;
} vmapple_ncm_where[] = {
    { 0x76000000, 0x7b000000 },
    { 0x8c000000, 0x90000000 },
};

/*
 * Renames it wherever it is found within those spans. *live is set, when the
 * caller cares, if the copy in the span the running kernel reads was one of
 * them: that is the copy worth waiting for, and the caller retries until it
 * shows up rather than stopping at the first rename.
 */
int vmapple_ncm_self_configure(bool *live)
{
    VMAppleMachineState *vms = VMAPPLE_MACHINE(qdev_get_machine());
    static const char need[32] = VMAPPLE_NCM_NEED;
    static const char give[32] = VMAPPLE_NCM_GIVE;
    bool all = g_str_equal(getenv("MBOOT_NCM_SCAN_ALL") ?: "", "1");
    uint64_t mem = vms->memmap[VMAPPLE_MEM].base;
    uint64_t span = MACHINE(vms)->ram_size;
    int patched = 0, started = qemu_clock_get_ms(QEMU_CLOCK_REALTIME);
    int i, last = all ? 1 : G_N_ELEMENTS(vmapple_ncm_where);

    if (live) {
        *live = false;
    }

    for (i = 0; i < last; i++) {
        uint64_t from = all ? mem : vmapple_ncm_where[i].from;
        uint64_t to = all ? mem + span : vmapple_ncm_where[i].to;
        uint8_t *ram = vmapple_ram(vms, from, to - from), *hit;
        uint64_t off = 0;

        if (!ram) {
            warn_report("vmapple: gpa 0x%" PRIx64 "-0x%" PRIx64 " is not mapped "
                        "in this process, so nothing in it can be renamed",
                        from, to);
            continue;
        }
        while ((hit = memmem(ram + off, (to - from) - off, give,
                             sizeof give)) != NULL) {
            off = (hit - ram) + sizeof give;
            memset(hit, 0, sizeof give);
            memcpy(hit, need, sizeof need);
            warn_report("vmapple: gpa 0x%" PRIx64 " now says %s=1 for the "
                        "guest's USB device, in place of %s: its NCM data "
                        "interface can configure and enable a network interface "
                        "of its own", from + (off - sizeof give),
                        VMAPPLE_NCM_NEED, VMAPPLE_NCM_GIVE);
            patched++;
            if (live && !all && i == G_N_ELEMENTS(vmapple_ncm_where) - 1) {
                *live = true;
            }
        }
    }

    if (patched) {
        warn_report("vmapple: renamed the device-tree property the guest's NCM "
                    "data interface wants in %d place%s in %" PRId64 " ms",
                    patched,
                    patched == 1 ? "" : "s",
                    qemu_clock_get_ms(QEMU_CLOCK_REALTIME) - started);
    } else {
        warn_report("vmapple: no padded device-tree property name %s in %s "
                    "(%" PRId64 " ms): either the guest has not built it yet "
                    "or it already says %s", VMAPPLE_NCM_GIVE,
                    all ? "all of guest memory" : "the spans it has been seen "
                    "in", qemu_clock_get_ms(QEMU_CLOCK_REALTIME) - started,
                    VMAPPLE_NCM_NEED);
    }
    return patched;
}

/*
 * Which USB device *configuration* the guest's USB device stack builds.
 *
 * The property is `configuration-string`, and its value is a key into
 * /System/Library/AppleUSBDevice/USBDeviceConfiguration.plist, which every
 * Apple system image carries: the value names a list of interface drivers, and
 * the guest presents exactly those interfaces on its USB device port. That is
 * not an inference from the plist alone. `ncmAuxBringup` is
 * [AppleUSBNCMControl, AppleUSBNCMData, AppleUSBNCMControlAux,
 * AppleUSBNCMDataAux], and a booted guest on this machine presented exactly
 * that: two CDC control/data pairs, with the union descriptors 0->1 and 2->3
 * and mtu 1514 (docs/RESTORE-ATTEMPT.md, runs 412 and 413 read the descriptor
 * off the wire). The same 14-byte value is in Apple's own device trees for
 * other platforms - it is in DeviceTree.j314cap.im4p three times - so it is a
 * platform default, not something this emulator chose.
 *
 * What `standardBringup` names is [AppleUSBMux] and what `muxNcmAux` names is
 * [AppleUSBMux, AppleUSBNCMControlAux, AppleUSBNCMDataAux]. AppleUSBMux is the
 * interface the restore's property bridge runs over, and no run of this project
 * has ever seen it on a *booted* guest's port: the restore saw it because the
 * ramdisk's bring-up selects a mux configuration, and a running install selects
 * the one its device tree names. So the value of this one property is the
 * difference between a running system with no host-side channel and a running
 * system that answers lockdown - and it is a property record in RAM, which is
 * what the NCM rename above already showed how to change.
 *
 * The record's length word is deliberately not touched: the value area is 14
 * bytes and the new string is written NUL-terminated inside it, so the record
 * keeps its size and every later record stays where the tree's own walk puts
 * it. A reader that trims trailing NULs (strcmp, a plist string) sees the new
 * name; a reader that compares the field by length would see the padding, which
 * is why the log below says what it left alone.
 *
 * MBOOT_ADT_CONFIGURATION=<name> asks for that value; without it nothing here
 * runs, so existing behaviour is unchanged. MBOOT_ADT_CONFIGURATION_FROM narrows
 * which copies are rewritten (default: the platform's own value), which is also
 * what makes the pass idempotent.
 */
#define VMAPPLE_USBCFG_NAME "configuration-string"
#define VMAPPLE_USBCFG_DEFAULT_FROM "ncmAuxBringup"

/* Wall clock, in the same shape hw/vmapple/virtio-usb.c stamps its lines with.
 * The device-tree pass and the vUSB link have to be ordered against each other -
 * which came first, the rewrite of a record or the guest's descriptor read - and
 * QEMU's own prefix carries no time of day. Run 418 could only bracket its
 * rewrites ("between 10:11:59 and the end of the log") because the pass's lines
 * were the unstamped ones. */
static const char *vmapple_wall_stamp(void)
{
    /* 32, not the 16 hw/vmapple/virtio-usb.c uses: gcc's truncation analysis sees
     * the tm fields as ints and warns that "[%02d:%02d:%02d.%03d]" may not fit in
     * 16, which is true of a struct tm read out of range and pointless to argue. */
    static char buf[32];
    struct timeval tv;
    struct tm tm;

    gettimeofday(&tv, NULL);
    localtime_r(&tv.tv_sec, &tm);
    snprintf(buf, sizeof(buf), "[%02d:%02d:%02d.%03d]",
             tm.tm_hour, tm.tm_min, tm.tm_sec, (int)tv.tv_usec / 1000);
    return buf;
}

/* Is a guest physical address in the span that the running kernel's own copy of the
 * tree has been seen in? The second of the two spans is that one, and `*live` tells
 * a caller whether it is worth waiting for another pass. */
static bool vmapple_adt_live_span(uint64_t gpa)
{
    int n = G_N_ELEMENTS(vmapple_ncm_where) - 1;

    return gpa >= vmapple_ncm_where[n].from && gpa < vmapple_ncm_where[n].to;
}

/* The addresses at which this pass has located a `configuration-string` record
 * since the boot began.
 *
 * A full sweep of the two spans costs the main loop 119-386 ms. Run 420 armed 180 of
 * them two seconds apart, and its trace holds no virtio-usb status or queue event at
 * all where run 419 - same binary but for the stamps, same guest, ten-second gap -
 * holds 4 and 36; the guest went on the bus three times in 420 and answered none of
 * the 105 requests the child sent (logs/vusb-link-counts-runs412-420.txt). Run 420
 * also attached its child at 100 s rather than 230 s, and a bus reset from a host
 * that arrives before the guest's device function is listening is its own way to
 * lose the link, so which of the two costs the queue events is not settled by those
 * runs. What is settled is the cost: a sweep is a third of a second of main loop,
 * three hundred and ten times a sweep minute, and a re-check of located records is a
 * memcmp and a length word each. So a sweep runs when there is nothing remembered and
 * every VMAPPLE_ADT_FULL_EVERY passes after that, and what runs in between is the
 * re-check. */
#define VMAPPLE_ADT_HOT 24
#define VMAPPLE_ADT_FULL_EVERY 30
static uint64_t vmapple_adt_hot[VMAPPLE_ADT_HOT];
static int vmapple_adt_hot_n;
static int vmapple_adt_pass;

static void vmapple_adt_hot_add(uint64_t gpa)
{
    int i;

    for (i = 0; i < vmapple_adt_hot_n; i++) {
        if (vmapple_adt_hot[i] == gpa) {
            return;
        }
    }
    if (vmapple_adt_hot_n < VMAPPLE_ADT_HOT) {
        vmapple_adt_hot[vmapple_adt_hot_n++] = gpa;
        return;
    }
    warn_report("%s vmapple: the located-record list is full at %d, so the copy at "
                "gpa 0x%" PRIx64 " is not remembered between passes and will only "
                "be re-checked on a full sweep", vmapple_wall_stamp(),
                VMAPPLE_ADT_HOT, gpa);
}

/* One located record: read the length word, compare the current value with `from`,
 * and set it to `want` where it stands. Returns 1 when the value was set this call,
 * 0 when it was left alone, and -1 when no padded record name sits at that address
 * any more - which is how a tree copy that has gone away leaves the list, and the
 * reason run 419's 0x77e679f0, seen on 23 passes, stopped being reported entirely. */
static int vmapple_adt_record(VMAppleMachineState *vms, uint64_t gpa,
                              const char *want, const char *from)
{
    static const char name32[32] = VMAPPLE_USBCFG_NAME;
    uint8_t *ram = vmapple_ram(vms, gpa, sizeof name32 + 4 + 64);
    uint32_t len;
    char *val;

    if (!ram || memcmp(ram, name32, sizeof name32)) {
        return -1;
    }
    len = ldl_le_p(ram + sizeof name32) & INT32_MAX;
    val = (char *) (ram + sizeof name32 + 4);
    if (len < 4 || len > 64) {
        warn_report("%s vmapple: a padded %s record at gpa 0x%" PRIx64 " carries a "
                    "length word of 0x%08x, which is not a value this pass can "
                    "read", vmapple_wall_stamp(), VMAPPLE_USBCFG_NAME, gpa, len);
        return 0;
    }
    if (strncmp(val, from, strlen(from))) {
        warn_report("%s vmapple: the %s record at gpa 0x%" PRIx64 " says \"%.*s\", "
                    "not \"%s\": left alone", vmapple_wall_stamp(),
                    VMAPPLE_USBCFG_NAME, gpa, (int) len, val, from);
        return 0;
    }
    memset(val, 0, len);
    memcpy(val, want, strlen(want));
    warn_report("%s vmapple: the %s record at gpa 0x%" PRIx64 " now names %s instead "
                "of %s, in the same value area and with its length word still %u - "
                "which keeps the record stride at 32 + 4 + %u, so the records after "
                "it stay where they were. Whether the guest's USB device reads this "
                "copy is a separate question; runs 417, 418 and 419 answered it no "
                "for the copies at the addresses those runs found",
                vmapple_wall_stamp(), VMAPPLE_USBCFG_NAME, gpa, want, from, len,
                (uint32_t) ROUND_UP(len, 4));
    return 1;
}

int vmapple_usb_configuration(bool *live)
{
    VMAppleMachineState *vms = VMAPPLE_MACHINE(qdev_get_machine());
    const char *want = getenv("MBOOT_ADT_CONFIGURATION");
    const char *from = getenv("MBOOT_ADT_CONFIGURATION_FROM") ?: VMAPPLE_USBCFG_DEFAULT_FROM;
    const char *every_s = getenv("MBOOT_ADT_FULL_EVERY");
    static const char name32[32] = VMAPPLE_USBCFG_NAME;
    bool all = g_str_equal(getenv("MBOOT_NCM_SCAN_ALL") ?: "", "1");
    uint64_t mem = vms->memmap[VMAPPLE_MEM].base;
    uint64_t span = MACHINE(vms)->ram_size;
    int patched = 0, asked = 0, dropped = 0, i;
    int started = qemu_clock_get_ms(QEMU_CLOCK_REALTIME);
    int last = all ? 1 : G_N_ELEMENTS(vmapple_ncm_where);
    int every = (every_s && *every_s) ? atoi(every_s) : VMAPPLE_ADT_FULL_EVERY;
    bool sweep = all || !vmapple_adt_hot_n ||
                 (every > 0 && (vmapple_adt_pass % every) == 0);
    char extra[96] = "";

    if (live) {
        *live = false;
    }
    if (!want || !*want) {
        return 0;
    }
    if (strlen(want) + 1 > 14 || strlen(from) + 1 > 14) {
        warn_report("vmapple: MBOOT_ADT_CONFIGURATION asks for %s over %s, and "
                    "the value area the record carries is 14 bytes: a longer "
                    "name would overwrite the next property record, so nothing "
                    "is changed", want, from);
        return -1;
    }

    if (sweep) {
        for (i = 0; i < last; i++) {
            uint64_t lo = all ? mem : vmapple_ncm_where[i].from;
            uint64_t hi = all ? mem + span : vmapple_ncm_where[i].to;
            uint8_t *ram = vmapple_ram(vms, lo, hi - lo), *hit;
            uint64_t off = 0;

            if (!ram) {
                continue;
            }
            while ((hit = memmem(ram + off, (hi - lo) - off, name32,
                                 sizeof name32)) != NULL) {
                uint64_t at = (hit - ram) + sizeof name32;   /* the length word */
                uint64_t gpa = lo + (hit - ram);
                int r;

                off = at;
                r = vmapple_adt_record(vms, gpa, want, from);
                if (r < 0) {
                    continue;
                }
                asked++;
                if (r > 0) {
                    patched++;
                    if (live && !all && vmapple_adt_live_span(gpa)) {
                        *live = true;
                    }
                }
                vmapple_adt_hot_add(gpa);
            }
        }
        vmapple_adt_pass = 0;
    } else {
        int keep = 0;

        for (i = 0; i < vmapple_adt_hot_n; i++) {
            uint64_t gpa = vmapple_adt_hot[i];
            int r = vmapple_adt_record(vms, gpa, want, from);

            if (r < 0) {
                dropped++;
                continue;
            }
            asked++;
            if (r > 0) {
                patched++;
                if (live && !all && vmapple_adt_live_span(gpa)) {
                    *live = true;
                }
            }
            vmapple_adt_hot[keep++] = gpa;
        }
        vmapple_adt_hot_n = keep;
    }
    vmapple_adt_pass++;
    if (dropped) {
        snprintf(extra, sizeof extra,
                 ", and %d located record(s) no longer hold the name at that "
                 "address and left the list", dropped);
    }

    /* "N of them set to X" was misleading in practice, and run 421 caught it by
     * being read wrong rather than by being measured wrong: 711 of its summaries
     * said "0 of them set to muxNcmAux" while the per-record lines above them said
     * the record already says muxNcmAux and was left alone. A zero there is the
     * success case, and a summary that reads like a failure gets acted on. So the
     * two kinds of zero are named: newly written this pass, and already naming the
     * wanted value. */
    warn_report("%s vmapple: %s - %d %s record%s in the searched spans: %d newly "
                "set to %s, %d already naming it, in %" PRId64 " ms%s%s",
                vmapple_wall_stamp(),
                sweep ? "full sweep of the spans" : "re-check of located records",
                asked, VMAPPLE_USBCFG_NAME, asked == 1 ? "" : "s", patched, want,
                asked - patched,
                qemu_clock_get_ms(QEMU_CLOCK_REALTIME) - started,
                asked ? "" : ": the tree copies have not been built yet, or are "
                          "outside the spans searched", extra);
    return patched;
}

/*
 * The one device-tree property whose absence is the current wall, and why it is
 * changed in the guest's RAM instead of on the disk.
 *
 * gpu-sysmem-reserve-percent sits in the gfx node with a length word of 0x8000000c.
 * The high bit of that word marks the value as a SysCfg key to resolve rather than a
 * literal, and the key it names is "syscfg/gsrp". This machine has no SysCfg
 * component - neither IPSW carries one - and 18 of the 25 properties that arrive as
 * references are simply gone from the tree the guest runs, which is how a property
 * that Apple's own component carries vanishes from the guest's own copy: 38.26 read
 * the live tree out of run 463's RAM and the gfx node has compatible, role=APV_GFX,
 * reg and interrupts, and no reservation property at all.
 *
 * The cost of that absence is measured and large. iBootStage2's own display driver
 * walks the whole six-rung IOSurface device-config ladder against reims-vgpu's model
 * and accepts our baseline - scripts/gfx-registers.py counts 42 register operations
 * in the first 24,577 bytes of run 464's serial - and after that byte the same run
 * issues zero accesses to 0x30200000 for the rest of a boot that reaches a desktop,
 * while WindowServer states the reason in its own words in the log ring: "
 * getParavirtDisplayCount: Did not find a AppleParavirtGPU". So the device is
 * acceptable to a 27-era Apple driver, the tree names it with role=APV_GFX and
 * interrupt 49, and the driver still publishes no service.
 *
 * Both disk routes are closed by measurement rather than by assumption. Editing the
 * tree inside the volume puts iBootStage2 into recovery mode: run 465 patched four
 * copies at remembered offsets and got recovery mode; run 466 patched four copies at
 * derived offsets, framing validated, reference bit cleared, budget respected, and
 * got serial byte-identical to run 465. It is the APFS System volume seal
 * re-verifying, and it does not care which bytes changed. The restore-side graft that
 * replaced it reaches the wrong component: dt_graft_syscfg_literal() runs from
 * recovery_send_component(), and the installed DeviceTree is sent from restore.c's
 * "About to send %s" path, which never calls it. Run 467 showed that from its log and
 * not from the source: the instrument spoke once, at 07:41:07 about the 12,229-byte
 * ramdisk tree, which carries no such record, and was silent at 08:24:19 when
 * DeviceTree itself went. idevicerestore contains no LZFSE anywhere, so even where it
 * does call the graft it holds the component compressed and cannot see the record.
 *
 * That leaves the copy in the guest's RAM, and two passes in this file that have
 * already changed records there and had the guest act on them: the NCM rename above,
 * and the nvram-bank geometry fix below, which is what took runs 109-126 out of
 * ramrod_wait_for_nvram and let the restore continue. That is the evidence that a
 * record rewritten here is a record the kernel reads, and it is why this pass is
 * written like those two rather than as a third attempt at the disk.
 *
 * Only what fits may change. The value area is 12 bytes and the offset of every
 * record behind it is computed from that, because an ADT is one flat serialization:
 * name (32) + length (4) + value (round_up(len, 4)). So the write clears the
 * reference bit, keeps the length word's value-byte count at 12, and puts the literal
 * and its NUL inside the 12 bytes already there - the same shape the disk experiment
 * aimed at, so the two stay comparable whichever one works.
 *
 * MBOOT_ADT_GSRP=<literal> asks for it; with no value set nothing here runs, so the
 * control boot and the grafted boot differ by one environment variable and nothing
 * else. MBOOT_ADT_GSRP_FROM narrows which copies are rewritten, defaulting to the
 * SysCfg name the record carries, which is also what makes the pass idempotent - a
 * copy that survives gets re-checked on every pass and must not be changed twice.
 */
#define VMAPPLE_GSRP_NAME "gpu-sysmem-reserve-percent"
#define VMAPPLE_GSRP_DEFAULT_FROM "syscfg/gsrp"
#define VMAPPLE_GSRP_REF 0x80000000u
static uint64_t vmapple_gsrp_hot[VMAPPLE_ADT_HOT];
static int vmapple_gsrp_hot_n;
static int vmapple_gsrp_pass;

static void vmapple_gsrp_hot_add(uint64_t gpa)
{
    int i;

    for (i = 0; i < vmapple_gsrp_hot_n; i++) {
        if (vmapple_gsrp_hot[i] == gpa) {
            return;
        }
    }
    if (vmapple_gsrp_hot_n < VMAPPLE_ADT_HOT) {
        vmapple_gsrp_hot[vmapple_gsrp_hot_n++] = gpa;
        return;
    }
    warn_report("%s vmapple: the gpu-sysmem-reserve-percent located-record list is "
                "full at %d, so the copy at gpa 0x%" PRIx64 " is only re-checked on a "
                "full sweep", vmapple_wall_stamp(), VMAPPLE_ADT_HOT, gpa);
}

/*
 * One located record: read the length word, and where it marks a SysCfg reference,
 * replace the value and clear the bit. Returns 1 when the value was set this call, 0
 * when it was left alone - including the good case, where a previous pass already
 * resolved it - and -1 when no padded record name sits at that address any more,
 * which is how a tree copy that has gone away leaves the list.
 */
static int vmapple_gsrp_record(VMAppleMachineState *vms, uint64_t gpa,
                               const char *want, const char *from)
{
    static const char name32[32] = VMAPPLE_GSRP_NAME;
    uint8_t *ram = vmapple_ram(vms, gpa, sizeof name32 + 4 + 64);
    uint32_t word, len;
    char *val;

    if (!ram || memcmp(ram, name32, sizeof name32)) {
        return -1;
    }
    word = ldl_le_p(ram + sizeof name32);
    len = word & 0x0fffffffu;
    val = (char *) (ram + sizeof name32 + 4);
    if (len < 4 || len > 512) {
        warn_report("%s vmapple: a padded %s record at gpa 0x%" PRIx64 " carries a "
                    "length word of 0x%08x, which is not a value this pass can read",
                    vmapple_wall_stamp(), VMAPPLE_GSRP_NAME, gpa, word);
        return 0;
    }
    if (!(word & VMAPPLE_GSRP_REF)) {
        warn_report("%s vmapple: the %s record at gpa 0x%" PRIx64 " already reads "
                    "\"%.*s\" as a literal (length word 0x%08x), so there is no SysCfg "
                    "name to resolve here and the record is left alone: this pass must "
                    "not change a copy twice", vmapple_wall_stamp(),
                    VMAPPLE_GSRP_NAME, gpa, (int) len, val, word);
        return 0;
    }
    if (strncmp(val, from, strlen(from))) {
        warn_report("%s vmapple: the %s record at gpa 0x%" PRIx64 " holds \"%.*s\", "
                    "not the SysCfg name %s it was expected to: left alone",
                    vmapple_wall_stamp(), VMAPPLE_GSRP_NAME, gpa, (int) len, val, from);
        return 0;
    }
    if (strlen(want) + 1 > len) {
        warn_report("%s vmapple: gpu-sysmem-reserve-percent's value area at gpa 0x%"
                    PRIx64 " is %u bytes and \"%s\" plus its NUL needs %zu. That value "
                    "area is what the offset of every record behind it is computed "
                    "from, so the replacement has to fit rather than the tree move",
                    vmapple_wall_stamp(), gpa, len, want, strlen(want) + 1);
        return -1;
    }
    memset(val, 0, len);
    memcpy(val, want, strlen(want));
    stl_le_p(ram + sizeof name32, len);      /* the reference bit is what comes off */
    warn_report("%s vmapple: the %s record at gpa 0x%" PRIx64 " now reads \"%s\" as a "
                "literal: the length word went 0x%08x -> 0x%08x and the value area "
                "stayed %u bytes, so the stride stayed 32 + 4 + %u and no record behind "
                "it moved. The guest had been reading a SysCfg key this machine never "
                "answers, which is how the property disappeared from its own tree. "
                "Whether XNU's GPU driver reads this copy is not answered here: run "
                "464's register trace, 42 operations from iBootStage2 and none from "
                "XNU, is what will say", vmapple_wall_stamp(), VMAPPLE_GSRP_NAME, gpa,
                want, word, len, len, (uint32_t) ROUND_UP(len, 4));
    return 1;
}

static int vmapple_gsrp_percent(bool *live)
{
    VMAppleMachineState *vms = VMAPPLE_MACHINE(qdev_get_machine());
    const char *want = getenv("MBOOT_ADT_GSRP");
    const char *from = getenv("MBOOT_ADT_GSRP_FROM") ?: VMAPPLE_GSRP_DEFAULT_FROM;
    const char *every_s = getenv("MBOOT_ADT_FULL_EVERY");
    static const char name32[32] = VMAPPLE_GSRP_NAME;
    bool all = g_str_equal(getenv("MBOOT_ADT_GSRP_SCAN_ALL") ?: "",
                           "1") || g_str_equal(getenv("MBOOT_NCM_SCAN_ALL") ?: "", "1");
    uint64_t mem = vms->memmap[VMAPPLE_MEM].base;
    uint64_t span = MACHINE(vms)->ram_size;
    int patched = 0, asked = 0, dropped = 0, i;
    int started = qemu_clock_get_ms(QEMU_CLOCK_REALTIME);
    int last = all ? 1 : G_N_ELEMENTS(vmapple_ncm_where);
    int every = (every_s && *every_s) ? atoi(every_s) : VMAPPLE_ADT_FULL_EVERY;
    bool sweep = all || !vmapple_gsrp_hot_n ||
                 (every > 0 && (vmapple_gsrp_pass % every) == 0);
    char extra[160] = "";

    if (live) {
        *live = false;
    }
    if (!want || !*want) {
        return 0;
    }

    if (sweep) {
        for (i = 0; i < last; i++) {
            uint64_t lo = all ? mem : vmapple_ncm_where[i].from;
            uint64_t hi = all ? mem + span : vmapple_ncm_where[i].to;
            uint8_t *ram = vmapple_ram(vms, lo, hi - lo), *hit;
            uint64_t off = 0;

            if (!ram) {
                continue;
            }
            while ((hit = memmem(ram + off, (hi - lo) - off, name32,
                                 sizeof name32)) != NULL) {
                uint64_t gpa = lo + (hit - ram);
                int r;

                off = (hit - ram) + sizeof name32;
                r = vmapple_gsrp_record(vms, gpa, want, from);
                if (r < 0) {
                    continue;
                }
                asked++;
                if (r > 0) {
                    patched++;
                    if (live && !all && vmapple_adt_live_span(gpa)) {
                        *live = true;
                    }
                }
                vmapple_gsrp_hot_add(gpa);
            }
        }
        vmapple_gsrp_pass = 0;
    } else {
        int keep = 0;

        for (i = 0; i < vmapple_gsrp_hot_n; i++) {
            uint64_t gpa = vmapple_gsrp_hot[i];
            int r = vmapple_gsrp_record(vms, gpa, want, from);

            if (r < 0) {
                dropped++;
                continue;
            }
            asked++;
            if (r > 0) {
                patched++;
                if (live && !all && vmapple_adt_live_span(gpa)) {
                    *live = true;
                }
            }
            vmapple_gsrp_hot[keep++] = gpa;
        }
        vmapple_gsrp_hot_n = keep;
    }
    vmapple_gsrp_pass++;
    if (dropped) {
        snprintf(extra, sizeof extra,
                 ", and the padded record name had gone from %d located address(es), "
                 "so that tree copy has stopped existing",
                 dropped);
    }

    /* The two kinds of zero are named, because run 421 read "0 of them set" as a
     * failure when it was the success case: a record the pass has already resolved
     * reports that it is a literal and is left alone. */
    warn_report("%s vmapple: %s for %s - %d record%s in the searched spans: %d newly "
                "set to \"%s\", %d already a literal or naming something else, in %"
                PRId64 " ms%s. If XNU's paravirtualized GPU driver publishes a service "
                "after this, the missing reservation property was load-bearing; if the "
                "register trace still shows nothing from XNU, it was not, and the "
                "finding that the driver never instantiates gets stronger rather than "
                "weaker.",
                vmapple_wall_stamp(),
                sweep ? "full sweep of the spans" : "re-check of located records",
                VMAPPLE_GSRP_NAME, asked, asked == 1 ? "" : "s", patched, want,
                asked - patched,
                qemu_clock_get_ms(QEMU_CLOCK_REALTIME) - started, extra);
    return patched;
}

/*
 * What the device tree says about NVRAM, and whether that is what the kernel
 * reads.
 *
 * The restore engine's checkpoints after storage all wait on an IOKit service
 * called IONVRAM, and none ever appears (docs/RESTORE-ATTEMPT.md, run 93:
 * "failed to clear remap nvram variable", result=24). Reading what the store
 * actually looks like says why it can refuse to exist at all: the factory
 * looks /chosen up on the ADT plane for the bank geometry - `nvram-bank-size`,
 * `nvram-bank-count`, `nvram-current-bank` - and for the store itself, which
 * iBoot carries as a `nvram-proxy-data` property holding the whole 512 KiB
 * image inline in the tree. The copy the restore uploaded to gpa 0x8ec00000
 * has the geometry, at 0x80000, 2, 1, and no store; the copy iBoot itself
 * built has both. So the probe in the kernel answers "NVRAM size is 0 bytes",
 * no service is published, and every run from 109 to 126 timed out in
 * ramrod_wait_for_nvram.
 *
 * So ask the question in the place the kernel asks it: search the spans that
 * hold a tree copy for the padded property name, the way the NCM rename does,
 * and report the length and value the record carries there. MBOOT_NVRAM_FIX=1
 * additionally writes the value the geometry should have into a record whose
 * value is zero, which is the difference between "the kernel was told the store
 * is zero bytes" and "the store itself is wrong": the first is fixed here, and
 * the second needs a synthesized store, which is what these logs are for.
 */
static const struct {
    char name[32];
    uint32_t want;      /* what a zero value should become, 0 leaves it alone */
} vmapple_nvram_geom[] = {
    { "nvram-bank-size",                 0x80000 },
    { "nvram-bank-count",                  2 },
    { "nvram-current-bank",                0 },
};

/* Where the NVRAM records actually are. The two spans the NCM rename uses are
 * 80 MiB and 64 MiB, and a pass over both runs five needles across 720 MB of
 * memmem with the main loop held - which at this point in a ramdisk boot is
 * also the only thing between the guest and its USB device bring-up, because
 * the main loop is where that model runs. Run 93, the only attempt that ever
 * got a StartRestore accepted, predates the pass; runs 96 to 101 with it never
 * got the guest onto the bus at all, while run 102 - the same boot with
 * MBOOT_NVRAM_SKIP=1 - was connected to restored 24 seconds after the
 * kernelcache. So the pass searches the two places the records have been seen
 * in, 34 MB rather than 144: every observation so far put the property records
 * between 0x773e0000 and 0x787d0000 (the firmware's tree, which moves from run
 * to run) and near 0x8ec00000 (the kernel's own copy, which does not).
 * MBOOT_NVRAM_ALL=1 still means the whole of guest RAM, for the question of
 * whether a third copy exists anywhere. */
/* A memory range the sweep searches. Named, because the same shape is needed
 * by the override below and by the caller, and two anonymous structs are not
 * the same type. */
typedef struct {
    uint64_t from, to;
} VmappleSpan;

/* The order is the one that decides things first. Runs 105 and 127 searched
 * them the other way round and reached only the first: 32 MiB is sixteen 2 MiB
 * windows at one window per half second of host time, so the firmware's copy
 * is not reached until eight seconds into a sweep - run 127 printed the store
 * it found there at that span's last window and never got to the second span
 * at all. The uploaded ramdisk's own tree is the copy the kernel reads
 * (/chosen measured at 0x8ec0ab28 in run 96, 0x8ec015c0 in run 127), so it is
 * searched first, and the firmware's copy is still searched in the same sweep
 * so its store can be stashed as the model and the two copies compared. */
static const VmappleSpan vmapple_nvram_where[] = {
    { 0x8eb00000, 0x8ef00000 },
    { 0x77000000, 0x79000000 },
};

/* Which span a record was printed from, in words the log can be read with -
 * a test on the index and the number of NCM spans used to agree by accident. */
static const char *const vmapple_nvram_where_label[] = {
    "the copy the restore uploaded, the one the kernel reads",
    "the span the firmware's tree is built in",
};

static const char vmapple_nvram_store[][32] = {
    "nvram-raw",
    "nvram-proxy-data",
};

/* adler32, as zlib computes it: two 16-bit running sums mod 65521, the high
 * half being the sum of the low one. The NVRAM store header keeps one over the
 * bank that follows it - measured against the guest's own store, adler32 of
 * store[0x14:0x80000] is exactly the word at +0x10, 0x084e0e03 - so any edit to
 * that header has to recompute it, or the kernel's first log line about NVRAM
 * is "header adler %#08X != calculated_adler %#08X". */
static uint32_t vmapple_adler32(const uint8_t *p, size_t n)
{
    uint32_t a = 1, b = 0;
    size_t i;

    for (i = 0; i < n; i++) {
        a = (a + p[i]) % 65521;
        b = (b + a) % 65521;
    }
    return (b << 16) | a;
}

/* The sweep's cursor and its throttle, at file scope so that the one-shot
 * pass over the tree the kernel was actually handed (vmapple_nvram_boot_tree)
 * can put its own span in and put the cursor back afterwards. */
static struct {
    unsigned span;
    uint64_t off;
    bool running;
} nvram_cur;
static gint64 nvram_last_us;
static bool nvram_wrote_once;
static VmappleSpan nvram_boot_span;

/* The beginning of a real NVRAM store, copied out of the copy of the tree
 * that has one. vmapple_nvram_geometry()'s V3 graft uses it as the model for
 * the copy that has none: the store header has one field whose meaning is
 * known (the adler32 at +0x10) and several whose meaning is not, so the
 * honest thing is to copy the firmware's bytes and change only the checksum
 * that is understood. Filled by the store-record loop, which reaches the
 * firmware's span before the kernel's in every sweep. */
static uint8_t nvram_proxy[0x400];
static size_t nvram_proxy_len;
static bool nvram_armed;
/* How many times each of the append's outcomes has been printed. They live at
 * file scope rather than in the function so that qemu_vmapple_nvram_arm can
 * zero them: run 139 spent its two "no store record yet" reports on the first
 * sweeps of the boot, when of course nothing has been found yet, and had
 * nothing left to say about the window that mattered after the bootx command
 * armed the pass. */
static size_t nvram_reported_slack, nvram_reported_have, nvram_reported_insert;
static size_t nvram_reported_rec, nvram_reported_walk;
/* The tree that wanted a store record and could not have one yet: gpa of its
 * first u32. Run 144 is the reason this exists. The pass sweeps the kernel's
 * span before the firmware's, the copy the restore uploaded sits in the first,
 * and iBoot's only real store - the 524288 byte nvram-proxy-data record that is
 * the model for the append - sits in the second. Every time the pass walked the
 * uploaded tree and printed "993912 bytes of zero follow the tree", there was
 * nothing to put into them yet; by the time the store had been found, the sweep
 * was two minutes from coming back. So the wish is remembered and granted on
 * the next window that contains it, which costs one extra sweep at the 500 ms
 * gap and nothing at all when the model happens to be found first. */
static uint64_t nvram_pending_tree;
/* How many times explain has reported, at file scope so that arming can zero
 * it: run 145 printed four reports and then went silent about the copy at
 * gpa 0x8ec00000 for the rest of a ten minute restore, because the budget had
 * been spent during the pre-bootx sweeps over the firmware's own tree - on the
 * very trees whose copies the upload later replaced. */
static int nvram_explained;
/* How many times the in-window append has been reported. */
static int nvram_reported_grow;
/* The window explain last reported on, so each window gets one report per
 * sweep rather than one report per phase. */
static uint64_t nvram_explained_window;

/* The whole record, not just its beginning: the 32-byte name field, the length
 * word and the value, exactly as iBoot's own tree lays them out. MBOOT_NVRAM_V3
 * =insert appends this to /chosen of the tree the kernel reads, which is the
 * only way to give the kernel a store without destroying something it asked
 * for: the rename that runs 128 to 132 did lost bootp-response, and in every
 * one of those runs the ramdisk never brought up its NCM data interface (no
 * NTB ever arrived, so no rename of ncm-self-configure fired), while run 126
 * and 127, same build with the graft not reaching the uploaded tree, had the
 * NCM driver moving NTBs within 185 ms of the bootx frame. Patch 0037 already
 * showed that a write into that tree is not free: writing 0x21f21e into
 * bootp-response there hung the guest before it reached the DFU stage.
 *
 * The record is 36 bytes plus the store, and iBoot's store is 0x80000 bytes,
 * so the record is 524324 bytes. The copy the kernel reads is 54664 bytes at
 * gpa 0x8ec00000 and runs 134 and 140 measured 993912 bytes of zero following
 * it, which is well past the 524324 the record needs. The firmware's own copy
 * at 0x78c4c000 has no slack at all, because it carries its store inline. */
static uint8_t nvram_rec[36 + 0x80000];
static size_t nvram_rec_len;

/* A device tree found by walking rather than by being told where it is.
 *
 * The grammar is run 115's, measured twice: a node is [u32 nprops][u32
 * nchildren], then nprops records of [32-byte name][u32 length][value][pad to
 * 4], then nchildren nodes. The length's high bit is set on some records - the
 * payload's first one, regulatory-model-number, carries 0x80000011 - and the
 * mask is what the tree itself steps by. A node's own name is one of its
 * properties, not one its parent carries; scripts/adt-nodes.py got that wrong
 * the first time and printed every sibling under the previous sibling's path.
 *
 * What is wanted is the /chosen node: its header, so the property count can be
 * raised, and the offset just past its last property, which is where a new
 * record goes. */
struct nvram_tree {
    size_t base;              /* offset in the window of the tree's first u32 */
    size_t fail;              /* where a walk that failed stopped, +0 if none */
    uint32_t fail_raw;        /* the length word that could not be stepped */
    char fail_name[33];       /* and the 32-byte name field it was reading */
    size_t size;              /* bytes the walk consumed */
    size_t node_hdr;          /* offset of the wanted node's header */
    size_t node_props_end;    /* offset past the wanted node's last record */
    uint32_t node_props;
    bool node;
    bool node_has_want;       /* the wanted record is a property somewhere */
    size_t want_at;           /* offset of that property's name field, or -1 */
    uint32_t want_len;        /* and the length word it carries */};

static bool nvram_walk_node(const uint8_t *ram, size_t max, size_t *o,
                            const char *want_name, const char *want_record,
                            struct nvram_tree *t)
{
    uint32_t nprops = ldl_le_p(ram + *o);
    uint32_t nchildren = ldl_le_p(ram + *o + 4);
    uint32_t i;
    size_t hdr = *o;
    size_t myname = 0;

    if (hdr + 8 > max || nprops > 0x400 || nchildren > 0x400) {
        t->fail = hdr;
        t->fail_raw = ldl_le_p(ram + hdr);
        {
            int k;

            for (k = 0; k < 32; k++) {
                t->fail_name[k] = isprint(ram[hdr + k]) ?
                                  (char)ram[hdr + k] : '.';
            }
            t->fail_name[32] = '\0';
        }
        return false;
    }
    *o += 8;
    for (i = 0; i < nprops; i++) {
        uint32_t len;

        if (*o + 36 > max) {
            t->fail = *o;
            return false;
        }
        len = ldl_le_p(ram + *o + 32) & INT32_MAX;
        if (len > max || *o + 36 + (size_t)len > max) {
            t->fail = *o;
            t->fail_raw = ldl_le_p(ram + *o + 32);
            {
                int k;

                for (k = 0; k < 32; k++) {
                    t->fail_name[k] = isprint(ram[*o + k]) ?
                                      (char)ram[*o + k] : '.';
                }
                t->fail_name[32] = '\0';
            }
            return false;
        }
        if (!myname && !memcmp(ram + *o, "name", 5)) {
            myname = *o + 36;
        }
        if (want_record &&
            !memcmp(ram + *o, want_record, strlen(want_record))) {
            t->node_has_want = true;
            if (t->want_at == (size_t)-1) {
                t->want_at = *o;
                t->want_len = len;
            }
        }
        *o += 36 + ((len + 3) & ~3U);
    }
    if (myname && want_name && !strcmp((const char *)ram + myname, want_name)) {
        t->node = true;
        t->node_hdr = hdr;
        t->node_props_end = *o;
        t->node_props = nprops;
    }
    for (i = 0; i < nchildren; i++) {
        if (!nvram_walk_node(ram, max, o, want_name, want_record, t)) {
            return false;
        }
    }
    return true;
}

/* Try every page boundary in the window as a tree's first u32. The first
 * filter rejects almost everything: a root header's two counts are small, and
 * the walk behind it has to make it all the way to a node named "chosen"
 * without a length word ever falling outside the window. The tree the restore
 * uploads begins at gpa 0x8ec00000, which is page aligned, so page steps lose
 * nothing that the runs have shown. */
static bool nvram_find_tree(const uint8_t *ram, size_t len, const char *node,
                            const char *record, struct nvram_tree *t,
                            struct nvram_tree *why, size_t *tried,
                            size_t *header_ok)
{
    size_t a;

    for (a = 0; a + 8 <= len; a += 0x1000) {
        struct nvram_tree probe = { .base = a, .want_at = (size_t)-1 };
        size_t o = a;

        if (ldl_le_p(ram + a) > 0x400 || ldl_le_p(ram + a + 4) > 0x400) {
            continue;
        }
        (*header_ok)++;
        if (!nvram_walk_node(ram, len, &o, node, record, &probe)) {
            (*tried)++;
            /* Keep the walk that got furthest into the window, which is the
             * one worth printing: it is the attempt closest to describing the
             * tree that is actually there. */
            if (why && (!why->fail || probe.fail >= why->fail)) {
                *why = probe;
                why->base = a;
            }
            continue;
        }
        probe.size = o - a;
        if (probe.size < 0x1000 || !probe.node) {
            continue;
        }
        *t = probe;
        return true;
    }
    return false;
}

/* The bytes at a guest physical address inside the machine's RAM. Run 164
 * caught this helper adding the physical-to-RAM-block offset twice:
 * vmapple_ram() is given a physical address and returns a pointer to it, so
 * adding pa - 0x70000000 again handed out a pointer half a gigabyte the wrong
 * side of the address named. Every run from 147 to 164 therefore read and wrote
 * that other place while reporting the address in the question - which is the
 * whole reason "the copy the restore uploaded reads as zeros by the time the
 * store model exists" looked true, why a 54664 byte write could be read back
 * correct at one host address and still leave the reported gpa zero, and why
 * run 148 died of SIGSEGV the first time the deferred path was reached: near
 * the top of RAM the doubled offset walked off the end of the block. */
static uint8_t *nvram_ram_of(uint64_t pa, size_t *len)
{
    VMAppleMachineState *vms = VMAPPLE_MACHINE(qdev_get_machine());
    MachineState *ms = MACHINE(vms);
    uint8_t *all = vmapple_ram(vms, pa, 4);
    uint64_t base = vms->memmap[VMAPPLE_MEM].base;

    if (!all) {
        return NULL;
    }
    *len = ms->ram_size - (pa - base);
    return all;
}

/* The 32 bytes at a host address, for the log. */
static void nvram_model_dump(void);

static const char *nvram_hex32_host(const uint8_t *p)
{
    static char hex[3 * 32 + 2] = { 0 };
    int k;

    for (k = 0; k < 32; k++) {
        sprintf(hex + k * 3, "%02x ", p[k]);
    }
    return hex;
}

/* The 32 bytes at a guest physical address, for the log. */
static const char *nvram_hex32(uint64_t pa)
{
    static char hex[3 * 32 + 2] = { 0 };
    size_t len = 0;
    const uint8_t *p = nvram_ram_of(pa, &len);
    int k;

    if (!p) {
        return "(not in RAM)";
    }
    for (k = 0; k < 32; k++) {
        sprintf(hex + k * 3, "%02x ", p[k]);
    }
    return hex;
}

/* How much zero follows this tree inside the window handed in. */
static size_t nvram_slack_of(const uint8_t *ram, size_t len,
                             const struct nvram_tree *t)
{
    size_t slack = 0;

    while (t->base + t->size + slack < len &&
           !ram[t->base + t->size + slack]) {
        slack++;
    }
    return slack;
}

static void nvram_hunt_copies(const char *why);

/* Everything the insert does once the tree is known: where /chosen ends, where
 * the wanted record already sits if it does, and how much zero follows the tree.
 * This is split out of nvram_grow_tree because the caller that found the tree
 * already holds a walk of it, and asking for a second walk is how the two
 * disagree: nvram_find_tree scans the window from its first page, and in the
 * kernel's window the tree does not start until a megabyte in, so the first
 * page whose two words look like counts can win. Runs 161 to 165 called the
 * append on gpa 0x8ec00000 with 993912 bytes of slack in front of it and heard
 * nothing back, because the second walk landed somewhere else and every reason
 * it gave had already spent its report quota. */
static bool nvram_grow_here(uint8_t *ram, size_t len, const char *node,
                           const char *record, uint64_t from,
                           const char *where, struct nvram_tree *t,
                           size_t slack)
{
    /* Where the wanted record sits, and how long its value is. */
    bool in_node = t->want_at != (size_t)-1 && t->node &&
                   t->want_at > t->node_hdr && t->want_at < t->node_props_end;

    if (t->node_has_want) {
        if (in_node && t->want_len == 0) {
            /* A record that is there but empty is a request, not an answer: the
             * tree the restore uploads carries nvram-proxy-data with a
             * zero-length value, because that field is filled in by SEP, which
             * this machine does not model. It cannot be grown where it lies -
             * the property after it is there at once - so it moves to the end of
             * /chosen's property list, where the slack is, and takes the model's
             * bytes with it. One memmove does both halves: everything after the
             * empty record shifts right by (rec - 36), closing the 36-byte hole
             * and opening the room for the filled record at the same time, and
             * the property count does not change. */
            size_t remove_len = 36 + ((t->want_len + 3) & ~3U);
            size_t shift = nvram_rec_len - remove_len;
            size_t tail = t->want_at + remove_len;

            if (slack < shift) {
                if (nvram_reported_slack++ < 6) {
                    warn_report("vmapple: gpa 0x%" PRIx64 "/%s has %s with a %u "
                                "byte value, and %zu of the tree's %zu bytes "
                                "are followed by slack, which is less than the "
                                "%zu needed to move it",
                                from + t->base, node, record, t->want_len,
                                t->size, slack, shift);
                }
                return false;
            }
            if (nvram_reported_insert++ >= 2) {
                return true;
            }
            memmove(ram + tail + shift, ram + tail, t->base + t->size - tail);
            memcpy(ram + t->want_at, nvram_rec, nvram_rec_len);
            warn_report("vmapple: gpa 0x%" PRIx64 ": /%s asked for %s and got a "
                        "%u byte value, so the empty record at gpa 0x%" PRIx64
                        " is replaced by the %zu byte record iBoot's own /%s "
                        "carries: the %zu bytes of tree after it shift by %zu, "
                        "the tree is %zu bytes now, and /%s still holds %u "
                        "properties",
                        from + t->base, node, record, t->want_len,
                        from + t->want_at, nvram_rec_len, node,
                        t->base + t->size - tail, shift, t->size + shift,
                        node, t->node_props);
            return true;
        }
        /* A record whose value is already the store's whole 524288 bytes is a
         * real store, not a hole to fill: iBoot's own copy and the model buffer
         * both look like that, and moving either would duplicate a store inside
         * a tree that is serving it. */
        if (nvram_reported_have++ < 6) {
            warn_report("vmapple: gpa 0x%" PRIx64 "/%s already has %s%s: the "
                        "value there is %u bytes and the model carries %zu, so "
                        "there is nothing to insert",
                        from + t->base, node, record, in_node ? "" : " elsewhere",
                        t->want_len, nvram_rec_len);
        }
        return false;
    }
    if (slack < nvram_rec_len) {
        if (nvram_reported_slack++ < 6) {
            warn_report("vmapple: gpa 0x%" PRIx64 ": the tree is %zu bytes and "
                        "%zu of slack follow it, which is less than the %zu "
                        "byte record this boot has to insert",
                        from + t->base, t->size, slack, nvram_rec_len);
        }
        return false;
    }
    if (nvram_reported_insert++ >= 2) {
        return true;
    }
    memmove(ram + t->node_props_end + nvram_rec_len, ram + t->node_props_end,
            t->size - (t->node_props_end - t->base));
    memcpy(ram + t->node_props_end, nvram_rec, nvram_rec_len);
    stl_le_p(ram + t->node_hdr, t->node_props + 1);
    warn_report("vmapple: gpa 0x%" PRIx64 ": inserted the %zu byte %s record "
                "that iBoot's own /%s carries into /%s of the tree at that "
                "address - %u properties are %u now, the tree is %zu bytes in "
                "a buffer with %zu bytes of slack, and nothing that was "
                "already there was overwritten (%s)",
                from + t->base, nvram_rec_len, record, node, node,
                t->node_props, t->node_props + 1, t->size + nvram_rec_len,
                slack, where);
    nvram_hunt_copies("immediately after the insert");
    return true;
}

/* Append the modelled record to /chosen of a tree in this window, if the tree
 * has no such property yet and the slack after the tree can hold it. The walk
 * starts at the window's first page, so it can land on a tree other than the
 * one the caller was looking at; the callers that know their own tree hand that
 * walk to nvram_grow_here instead. */
static bool nvram_grow_tree(uint8_t *ram, size_t len, const char *node,
                            const char *record, uint64_t from,
                            const char *where)
{
    struct nvram_tree t;
    struct nvram_tree why = { 0 };
    size_t tried = 0, ok = 0;
    size_t slack = 0;

    if (nvram_rec_len < 0x1000) {
        if (nvram_reported_rec++ < 4) {
            warn_report("vmapple: gpa 0x%" PRIx64 ": asked to append a store "
                        "record to a tree, but no store record has been found "
                        "in any window yet this boot", from);
        }
        return false;
    }
    if (!nvram_find_tree(ram, len, node, record, &t, &why, &tried, &ok)) {
        if (nvram_reported_walk++ < 8) {
            warn_report("vmapple: gpa 0x%" PRIx64 " (%s): %zu of this window's "
                        "%zu pages start on what could be a node header, %zu of "
                        "those were walked, and none is a device tree with a "
                        "/%s node: the walk that got furthest started at gpa "
                        "0x%" PRIx64 " and stopped at gpa 0x%" PRIx64 " where "
                        "the 32 bytes are \"%s\" and the length word after "
                        "them is 0x%08" PRIx32,
                        from, where,
                        ok, len >> 12, tried, node, from + why.base,
                        from + why.fail, why.fail_name, why.fail_raw);
        }
        return false;
    }
    slack = nvram_slack_of(ram, len, &t);
    return nvram_grow_here(ram, len, node, record, from, where, &t, slack);
}

/* Grow the tree that begins at this guest physical address. This is the
 * deferred path: the model and the tree are found in different spans, and with
 * one window per poll tick they are normally found in different sweeps too, so
 * the wish remembers an address and this function goes back to it. Getting an
 * address into a pointer was exactly what nvram_ram_of got wrong until run 164:
 * it added the physical-to-RAM-block offset twice - vmapple_ram() already
 * returns a pointer to the address asked for - so every read and write handed
 * out by it landed `pa - 0x70000000` bytes past the address named. Runs 147 to
 * 164 then measured a fiction: "the copy at gpa 0x8eb00000 reads as zeros by
 * the time the store model exists", "we wrote 54664 bytes to it and read them
 * back correct while the same address still read zeros" - and the tree said to
 * have been taken back had never been taken back, because the pass was standing
 * half a gigabyte away from it. Run 148's SIGSEGV was that same offset writing
 * past the end of the RAM block, which is why the crash appeared whenever the
 * deferred path was reached at all. */
static bool nvram_grow_at(uint64_t gpa, const char *where)
{
    size_t len = 0;
    uint8_t *ram;
    /* A device tree starts on a page boundary; the address remembered names the
     * page a record inside it was found on, which is at or before that start. */
    uint64_t from = gpa & ~(uint64_t)(0x1000 - 1);

    if (!(ram = nvram_ram_of(from, &len))) {
        warn_report("vmapple: the deferred append at gpa 0x%" PRIx64 " is not "
                    "in RAM at all, so it can neither walk nor write it", gpa);
        return false;
    }
    if (len > 8 * 1024 * 1024) {
        /* Nothing worth growing is longer than that, and the slack search and
         * the memmove of the tree's own tail are bounded by what is handed in:
         * four times the biggest tree seen so far is plenty of headroom. */
        len = 8 * 1024 * 1024;
    }
    warn_report("vmapple: the deferred append walks gpa 0x%" PRIx64 ": its "
                "first 32 bytes are \"%s\" (a node header starts on a property "
                "count), %zu bytes of RAM follow it, the host pointer the walk "
                "writes through is %p, and the same 32 bytes through that "
                "pointer read \"%s\"; nvram_ram_of used to add the "
                "physical-to-block offset twice, which put that pointer %s bytes "
                "away and is the whole reason runs 147 to 164 saw a tree that "
                "had been \"taken back\"",
                from, nvram_hex32(from), len, (void *)ram,
                nvram_hex32_host(ram),
                from >= VMAPPLE_MACHINE(qdev_get_machine())->memmap[VMAPPLE_MEM].base ?
                "half a gigabyte the wrong side of the address named" : "");
    return nvram_grow_tree(ram, len, "chosen", "nvram-proxy-data", from, where);
}

/* Say what happens when the tree that holds a found record is walked from the
 * page boundary that record sits on. Run 133 is the reason this exists: the
 * pass found the geometry records at 0x8ec009f4, 0x8ec00d88 and 0x8ec00f04 -
 * which are the offsets the DeviceTree the restore uploaded has them at - but
 * no tree in either kernel-span window passed the walk, so the append that
 * would have needed that walk said nothing at all and the run gave no hint of
 * which of the two is true. A walk that fails says where it stopped, and the
 * name field and length word it stopped on; a walk that succeeds says how long
 * the tree is, where /chosen's property list ends, and how much zero follows,
 * which is what an insert has to fit in - and, since run 140, where the insert
 * itself happens, because this pass is the only moment the tree is known to be
 * complete. */
static void nvram_explain(uint8_t *ram, size_t len, size_t rec, uint64_t from,
                          const char *where, size_t hit)
{
    const char *debug_wish = getenv("MBOOT_NVRAM_WISH");
    struct nvram_tree t = { .want_at = (size_t)-1 };
    size_t base = rec & ~(size_t)(0x1000 - 1);
    size_t o = base;
    size_t slack = 0;

    /* One report per window per sweep, which is what the cursor telling us it
     * has come back round to this same window means. A per-phase budget of a
     * dozen reports is spent before the phase is half over - run 162 printed no
     * report at all about the copy at gpa 0x8eb00000 because the twelve had gone
     * on the firmware's trees - and the pass needs to see this tree on every
     * sweep, because it is looking for the moment the bytes stop being there. */
    if (nvram_explained_window == from || base + 8 > len) {
        return;
    }
    nvram_explained_window = from;
    nvram_explained++;
    if (getenv("MBOOT_NVRAM_WISH")) {
        char hex[3 * 32 + 2] = { 0 };
        int k;

        for (k = 0; k < 32; k++) {
            sprintf(hex + k * 3, "%02x ", ram[base + k]);
        }
        warn_report("vmapple: explain reads the page under its record, gpa 0x%"
                    PRIx64 ", as \"%s\" (first word 0x%08x); the window it is "
                    "in starts at gpa 0x%" PRIx64 " and the record at gpa 0x%"
                    PRIx64 " reads 0x%08x 0x%08x",
                    from + base, hex, ldl_le_p(ram + base), from, from + rec,
                    ldl_le_p(ram + rec), ldl_le_p(ram + rec + 4));
    }
    t.base = base;
    if (!nvram_walk_node(ram, len, &o, "chosen", "nvram-proxy-data", &t)) {
        warn_report("vmapple: gpa 0x%" PRIx64 ": walking the device tree that "
                    "holds the record at gpa 0x%" PRIx64 " stopped at gpa 0x%"
                    PRIx64 ": the 32 bytes there are \"%s\" and the length "
                    "word after them is 0x%08" PRIx32 ", which no property "
                    "list of this shape can step over",
                    from + base, from + rec, from + t.fail, t.fail_name,
                    t.fail_raw);
        return;
    }
    /* nvram_walk_node leaves o one past the last byte of the tree it walked;
     * explain never set t.size, which is why run 156 stashed "the whole 0 byte
     * tree" - the walk succeeded, the size was never asked for. */
    t.size = o - base;
    /* The record this pass was called for is also where the model comes from,
     * if it is a store at all: name field, length word and value, fetched by
     * guest physical address because a 512 KiB value does not stay inside the
     * 2 MiB window that found it. Run 142 showed what happens without this:
     * explain visited gpa 0x8ec00000 six times after bootx, each time finding
     * a complete tree and 993912 bytes of slack to grow it into, and each time
     * nvram_rec_len was still 0 because the kernel's span is swept before the
     * firmware's and the only real store this boot has sits in the firmware's -
     * so every one of those visits printed its report and appended nothing. */
    if (!nvram_rec_len) {
        uint32_t rlen = ldl_le_p(ram + rec) & INT32_MAX;

        if (rlen >= 0x1000 && rlen <= sizeof nvram_rec - 36) {
            uint8_t *whole = vmapple_ram(VMAPPLE_MACHINE(qdev_get_machine()),
                                        from + hit + 36, rlen);

            if (whole) {
                memcpy(nvram_rec, ram + hit, 36);
                memcpy(nvram_rec + 36, whole, rlen);
                nvram_rec_len = 36 + rlen;
                nvram_model_dump();
            }
        }
    }
    t.size = o - base;
    while (o + slack < len && !ram[o + slack]) {
        slack++;
    }
    warn_report("vmapple: gpa 0x%" PRIx64 ": the device tree there is %zu "
                "bytes, its /chosen node has %u properties ending at gpa 0x%"
                PRIx64 ", it %s a nvram-proxy-data record, and %zu bytes of "
                "zero follow the tree",
                from + base, o - base, t.node_props,
                from + t.node_props_end, t.node_has_want ? "has" : "has no",
                slack);

    /* And here is where the append belongs.
     *
     * A sweep of the two kernel spans is one window per poll tick, and once 200
     * ticks have gone by the gap between sweeps is 500 ms. bootx - the command
     * that tells the firmware to start loading the ramdisk, the DeviceTree and
     * the kernelcache, and the point at which the pass is armed - goes out about
     * two minutes before the last of that upload lands. Run 140 measured both
     * halves of what follows: six times the geometry records were found in this
     * window and each time explain had already walked a complete tree there
     * with 993912 bytes of slack, while the append had visited that same window
     * earlier in the sweep and found only 47 of its 352 candidate pages
     * walkable, because the DeviceTree was still arriving byte by byte. By the
     * time the tree was known complete, the sweep had moved past it and would
     * not come back for minutes. Growing the tree in the pass that proves it is
     * complete is what closes that gap. */
    /* MBOOT_NVRAM_WISH names a page to treat as the deferred tree, from the
     * first report onward. It exists so the append path can be reproduced with
     * no restore and no bridge at all: run 148 took SIGSEGV eleven seconds into
     * a boot, having appended to a tree at an address that was wishful rather
     * than walked, and standing that situation up on demand is the only way to
     * be handed the faulting frame instead of guessing at it. */
    if (debug_wish) {
        nvram_pending_tree = strtoull(debug_wish, NULL, 0);
    }
    if (!nvram_armed) {
        return;
    }
    if (nvram_rec_len < 0x1000) {
        if (nvram_pending_tree != from + t.base) {
            warn_report("vmapple: the deferred append now points at gpa 0x%"
                        PRIx64 ", seen from a record found at gpa 0x%" PRIx64
                        " in the sweep of %s", from + t.base, from + rec, where);
        }
        /* Only a tree that is missing the record is asking for one. Run 165
         * let the firmware's own copy take this slot - it carries a complete
         * 524288 byte store of its own - and the deferred append then spent
         * every store hit in the run growing a tree that had nothing to
         * receive, while the copy at gpa 0x8ec00000 with no record at all went
         * unserved. */
        if (!t.node_has_want) {
            nvram_pending_tree = from + t.base;
        }
        if (nvram_reported_rec++ < 2) {
            warn_report("vmapple: gpa 0x%" PRIx64 ": this tree has %zu bytes of "
                        "slack to grow into but the store model is %zu bytes - "
                        "0 means no nvram-proxy-data record of store size has "
                        "been copied into the model buffer yet, and the kernel's "
                        "span is swept before the firmware's, where iBoot's only "
                        "such record sits - so the append is deferred to the "
                        "sweep that finds a store record",
                        from + t.base, slack, nvram_rec_len);
        }
        return;
    }
    if (slack >= nvram_rec_len) {
        /* Grow it here, in the window whose bytes this function has already
         * walked: looking the tree up again by address is what nvram_ram_of
         * got wrong, and the sweep that proves the tree complete is holding
         * the only correct pointer to it. */
        if (nvram_reported_grow++ < 12) {
            warn_report("vmapple: gpa 0x%" PRIx64 ": this sweep holds the "
                        "bytes, so the append is made here rather than "
                        "deferred: the model is %zu bytes, %zu bytes of tree "
                        "are followed by %zu of slack, /%s holds %u properties "
                        "ending at offset 0x%zx of the tree, and the tree "
                        "starts at offset 0x%zx of this window",
                        from + t.base, nvram_rec_len, t.size, slack, "chosen",
                        t.node_props, t.node_props_end - t.base, t.base);
        }
        if (nvram_grow_here(ram, len, "chosen", "nvram-proxy-data", from,
                            where, &t, slack)) {
            nvram_armed = false;
            nvram_wrote_once = true;
            nvram_pending_tree = 0;
        }
    }
}



/* The moment worth waiting for is not a time, it is a command: the restore's
 * bootx. Until the guest is told to boot the ramdisk, whatever sits at the
 * addresses a device-tree copy has been seen at is the tree the firmware built
 * - not the one the restore uploaded, which is what the kernel will read. Run
 * 125 proved that: it grafted cl4-entropy at 0x8ec01408 in the first sweep of
 * the boot, long before the upload, and the copy it edited was the firmware's
 * own. */
static const VmappleSpan *vmapple_nvram_spans(unsigned *n);


/* Look for the store before looking for the tree. The two live in different
 * spans, and the kernel's span - the one that holds the device-tree copy the
 * restore uploads - is swept first, so in every sweep until now the tree was
 * walked while the model of the store was still unknown, the append deferred,
 * and by the sweep that found the store the buffer had been written over: run
 * 168 printed "the store model is 0 bytes" against gpa 0x8ec00000 eleven times
 * and walked a complete 54664 byte tree twelve times, then found the model at
 * gpa 0x78fa97d8 and appended to a buffer that no longer held a tree at all -
 * "1006 of this window's 2048 pages start on what could be a node header, 339
 * of those were walked, and none is a device tree with a /chosen node", the
 * walk that got furthest stopping at gpa 0x8ec0c07c on a name field of
 * "property_name" and a length word of 0x01840103. The store is iBoot's own,
 * it has sat in the firmware's span since long before bootx, and it does not
 * move; the upload does not. So get it out of the way first. */
/* Which sweeps run the all-RAM copy hunt (MBOOT_NVRAM_HUNT=<sweep>; 0 turns
 * it off). It holds the main loop for most of a second, so it is not
 * something to do on every sweep; it is the only way to answer whether the
 * copy that was grown is the copy the kernel reads. */
static int hunt_at = 40;

/* Every copy of a device tree's nvram-proxy-data record anywhere in the
 * machine. Run 169 grew the copy at gpa 0x8ec00000 - 82 properties became 83,
 * a 54664 byte tree became 578988 bytes in a buffer with 993912 bytes of slack
 * - and IONVRAM still did not come up. That leaves two explanations: the store
 * is not what the driver is waiting for, or the driver is reading a copy made
 * somewhere else or before the append. The second is cheap to settle, and this
 * machine demonstrably holds more than one tree: iBoot's own at gpa
 * 0x77504000 runs 555676 bytes with 108 properties in /chosen, while the copy
 * the restore uploaded at gpa 0x8ec00000 runs 54664 with 82. Walking all of RAM
 * holds the main loop for the better part of a second, so it runs on request
 * (MBOOT_NVRAM_HUNT=1) and only at a few points in a run. */
static void nvram_hunt_copies(const char *why)
{
    VMAppleMachineState *vms = VMAPPLE_MACHINE(qdev_get_machine());
    MachineState *ms = MACHINE(vms);
    uint64_t base = vms->memmap[VMAPPLE_MEM].base;
    uint64_t pa;
    int found = 0;

    warn_report("vmapple: %s: hunting every nvram-proxy-data record in the "
                "machine's %zu MiB of RAM", why, (size_t)(ms->ram_size >> 20));
    for (pa = base; pa + 0x1000 <= base + ms->ram_size && found < 48;
         pa += 2u << 20) {
        size_t len = MIN((uint64_t)(2u << 20), base + ms->ram_size - pa);
        uint8_t *ram = vmapple_ram(vms, pa, len);
        size_t off = 0;
        uint8_t *hit;

        if (!ram) {
            continue;
        }
        while (found < 48 &&
               (hit = memmem(ram + off, len - off, "nvram-proxy-data", 17))
               != NULL) {
            size_t at = (hit - ram) + 32;
            uint32_t rlen = at + 4 <= len ? ldl_le_p(ram + at) : 0;
            size_t name_off = (hit - ram) >= 32 ? (size_t)(hit - ram) - 32 : 0;

            off = hit - ram + 1;
            found++;
            warn_report("vmapple: copy #%d: a record named at gpa 0x%" PRIx64
                        " carries a length word of 0x%08x (%u bytes); the value "
                        "there begins \"%s\" and the 32 bytes before the name "
                        "are \"%s\"",
                        found, pa + (hit - ram) - 32, rlen, rlen & INT32_MAX,
                        nvram_hex32_host(ram + at + 4),
                        nvram_hex32_host(ram + name_off));
        }
    }
    warn_report("vmapple: the hunt found %d nvram-proxy-data record%s in this "
                "machine", found, found == 1 ? "" : "s");
}

/* The other direction from a deferred append: the model was just found, so go
 * and look for a tree that wants it, right now, in the spans this pass is not
 * standing in. Runs 168 and 170 show why the deferral cannot work on its own:
 * the kernel's span is swept first, so the tree is always walked while the
 * model is unknown, and by the sweep that learns the model the upload has
 * written over the buffer - run 168 walked a complete 54664 byte tree twelve
 * times and then, once the model was known, "1006 of this window's 2048 pages
 * start on what could be a node header, 339 of those were walked, and none is
 * a device tree with a /chosen node". Neither the model nor the tree is the
 * problem; the two are simply never known in the same sweep. So when the store
 * turns up, do not remember an address and hope: walk the spans that hold the
 * copy the restore uploaded, in this breath. Run 169 caught that moment once
 * out of eleven boots. */
static bool nvram_grow_other_spans(uint64_t window, const char *why)
{
    unsigned n, i;
    const VmappleSpan *where = vmapple_nvram_spans(&n);
    VMAppleMachineState *vms = VMAPPLE_MACHINE(qdev_get_machine());

    if (nvram_rec_len < 0x1000) {
        return false;
    }
    for (i = 0; i < n; i++) {
        uint64_t from;

        for (from = where[i].from; from < where[i].to; from += 2u << 20) {
            size_t len = MIN((uint64_t)(2u << 20), where[i].to - from);
            uint8_t *ram = vmapple_ram(vms, from, len);

            if (!ram || (from < window + len && window < from + len)) {
                continue;
            }
            if (nvram_grow_tree(ram, len, "chosen", "nvram-proxy-data", from,
                                why)) {
                return true;
            }
        }
    }
    return false;
}

/* The store that iBoot builds does not exist when bootx arms the pass: run 172
 * searched all 4096 MiB at that moment, taking 27278 ms, and found nothing.
 * That makes the one question left about the append impossible to answer in a
 * single boot, because in every boot the record is written after the kernel
 * has read the tree. So carry the record across boots: MBOOT_NVRAM_DUMP=<path>
 * writes the captured record to a file the first time a sweep captures one, and
 * MBOOT_NVRAM_MODEL=<path> reads it back at bootx, before any tree is walked.
 * The file is 524324 bytes: the 32-byte name field, the length word and the
 * 524288 byte store, byte for byte as the firmware wrote them. A run that
 * starts from the file has a complete store in the copy the kernel reads
 * before the kernel reads it, which is the difference between "the store is
 * not what IONVRAM waits for" and "the store arrived 15 seconds too late". */
static void nvram_model_dump(void)
{
    const char *path = getenv("MBOOT_NVRAM_DUMP");
    static bool done;

    if (!path || !*path || done || nvram_rec_len < 0x1000) {
        return;
    }
    done = true;
    if (g_file_set_contents(path, (const char *) nvram_rec, nvram_rec_len,
                            NULL)) {
        warn_report("vmapple: the captured %zu byte nvram-proxy-data record "
                    "was written to %s", nvram_rec_len, path);
    } else {
        warn_report("vmapple: the %zu byte record could not be written to %s",
                    nvram_rec_len, path);
    }
}

static void nvram_model_load(void)
{
    const char *path = getenv("MBOOT_NVRAM_MODEL");
    char *buf = NULL;
    gsize n = 0;

    if (!path || !*path || nvram_rec_len >= 0x1000) {
        return;
    }
    if (!g_file_get_contents(path, &buf, &n, NULL)) {
        warn_report("vmapple: MBOOT_NVRAM_MODEL names %s, which could not be "
                    "read: the append will have to wait for a store built by "
                    "this boot after all", path);
        return;
    }
    if (n < 0x1000 + 36 || n > sizeof nvram_rec) {
        warn_report("vmapple: the file at %s is %zu bytes, which is not a "
                    "nvram-proxy-data record: it has to be at least 36 bytes "
                    "of header plus a 0x1000 byte store and at most %zu bytes",
                    path, n, sizeof nvram_rec);
        g_free(buf);
        return;
    }
    memcpy(nvram_rec, buf, n);
    nvram_rec_len = n;
    g_free(buf);
    warn_report("vmapple: the %zu byte nvram-proxy-data record was read from "
                "%s: its name field reads \"%s\" and the length word after it "
                "says 0x%08x, so a tree can be grown before this boot has "
                "built a store of its own", n, path,
                nvram_hex32_host(nvram_rec), ldl_le_p(nvram_rec + 32));
}

static void nvram_seed_model(const char *why)
{
    VMAppleMachineState *vms = VMAPPLE_MACHINE(qdev_get_machine());
    MachineState *ms = MACHINE(vms);
    unsigned nspans, i, j;
    const VmappleSpan *where = vmapple_nvram_spans(&nspans);
    VmappleSpan all[2];
    gint64 t0 = g_get_monotonic_time();

    /* The two spans the pass knows about are where the store was last seen,
     * which is not the same as where it is when bootx arms the pass: run 171
     * found nothing in them and printed "no record of store size was found in
     * the spans the pass knows about". Searching the whole machine is four GiB
     * of memmem and measured 27278 ms (run 172), which holds the main loop for
     * that long at the exact moment the link has just come up - and it still
     * found no record, because at bootx the store does not exist yet: the hunt
     * at the insert finds it at gpa 0x782fd7b8 later in the same run. So the
     * wide search is available under MBOOT_NVRAM_SEED=all for measuring where
     * the store first appears, and off by default. */
    if (g_strcmp0(getenv("MBOOT_NVRAM_SEED"), "all") == 0) {
        all[0] = (VmappleSpan) { vms->memmap[VMAPPLE_MEM].base,
                                 vms->memmap[VMAPPLE_MEM].base +
                                 ms->ram_size };
        where = all;
        nspans = 1;
    }

    nvram_model_load();
    if (nvram_rec_len >= 0x1000) {
        return;
    }
    for (i = 0; i < nspans && nvram_rec_len < 0x1000; i++) {
        uint64_t from;

        for (from = where[i].from; from < where[i].to &&
             nvram_rec_len < 0x1000; from += 2u << 20) {
            size_t len = MIN((uint64_t)(2u << 20), where[i].to - from);
            uint8_t *ram = vmapple_ram(vms, from, len);
            size_t off = 0;

            if (!ram) {
                continue;
            }
            for (j = 0; j < G_N_ELEMENTS(vmapple_nvram_store) &&
                 nvram_rec_len < 0x1000; j++) {
                const char (*name)[sizeof vmapple_nvram_store[j]] =
                    &vmapple_nvram_store[j];
                uint8_t *hit;

                while (nvram_rec_len < 0x1000 &&
                       (hit = memmem(ram + off, len - off, *name,
                                     sizeof *name)) != NULL) {
                    size_t at = (hit - ram) + sizeof *name;
                    uint32_t rlen = ldl_le_p(ram + at) & INT32_MAX;
                    uint8_t *whole;

                    off = hit - ram + 1;
                    if (rlen < 0x1000 ||
                        rlen > sizeof nvram_rec - 36) {
                        continue;
                    }
                    whole = vmapple_ram(vms, from + at + 4, rlen);
                    if (!whole) {
                        continue;
                    }
                    memcpy(nvram_rec, hit, 36);
                    memcpy(nvram_rec + 36, whole, rlen);
                    nvram_rec_len = 36 + rlen;
                    nvram_model_dump();
                    warn_report("vmapple: %s: the store model was taken from "
                                "gpa 0x%" PRIx64 " before any tree is looked "
                                "for: %zu bytes, the first 16 of the value "
                                "being 5a 82 02 00 6e 76 72 61 6d, and the "
                                "append no longer has to wait for a sweep of "
                                "the firmware's span to come round",
                                why, from + (hit - ram), nvram_rec_len);
                }
            }
        }
    }
    warn_report("vmapple: %s: the search for the store took %" G_GINT64_FORMAT
                " ms", why, (g_get_monotonic_time() - t0) / 1000);
    if (nvram_rec_len < 0x1000) {
        warn_report("vmapple: %s: no record of store size was found, so the "
                    "append will have to wait for a sweep after all", why);
    }
}

void qemu_vmapple_nvram_arm(void)
{
    hunt_at = (int) g_ascii_strtoll(getenv("MBOOT_NVRAM_HUNT") ?
                                    getenv("MBOOT_NVRAM_HUNT") : "40",
                                    NULL, 0);
    if (nvram_armed) {
        return;
    }
    nvram_armed = true;
    /* Start the sweep over at the kernel's span. The pass is one window per
     * tick, the kernel's span is the first of the four, and the copy the
     * restore uploaded sits in its fifteenth window; a sweep already under way
     * somewhere in the firmware's 80 MiB would put the append two or three
     * sweeps - minutes at 500 ms of gap - behind the read it is meant to
     * precede. */
    nvram_cur.running = false;
    nvram_cur.span = 0;
    nvram_cur.off = 0;
    nvram_reported_slack = nvram_reported_have = nvram_reported_insert = 0;
    nvram_reported_rec = nvram_reported_walk = 0;
    nvram_reported_grow = 0;
    nvram_explained = 0;
    nvram_explained_window = 0;
    nvram_pending_tree = 0;
    nvram_seed_model("bootx crossed to the bridge");
    /* With a record in hand, grow the tree now rather than on a later sweep.
     * This is the whole point of carrying the record across boots: the copy
     * the restore uploaded is in RAM at this moment, the kernel has not read
     * it yet, and every previous append ran after that read. */
    if (nvram_rec_len >= 0x1000 &&
        g_strcmp0(getenv("MBOOT_NVRAM_AT_ARM"), "0") != 0) {
        if (nvram_grow_other_spans(0, "bootx itself, before the kernel is "
                                      "handed the copy the restore uploaded")) {
            warn_report("vmapple: the tree the restore uploaded was grown at "
                        "bootx, before the kernel read it");
        } else {
            warn_report("vmapple: bootx has a %zu byte record to give and no "
                        "tree in the spans will take it", nvram_rec_len);
        }
    }
    warn_report("vmapple: bootx crossed the link to the bridge: the device-tree "
                "copy the restore uploaded is about to be read, and the NVRAM "
                "pass is looking for a store to build there now");
}
/* Which sweeps run the all-RAM copy hunt (MBOOT_NVRAM_HUNT=<sweep>; 0 turns
 * it off). It holds the main loop for most of a second, so it is not
 * something to do on every sweep; it is the only way to answer whether the
 * copy that was grown is the copy the kernel reads. */
static bool nvram_boot_only;

/* The device tree XNU was handed, straight out of its boot arguments:
 * deviceTreeP at +0x60, virtBase at +0x08, physBase at +0x10, deviceTreeLength
 * at +0x68 - the same pairing vmapple_no_sep walks to append /filesystems.
 * Search exactly that and the question "which copy does the kernel read?"
 * stops being a guess: every NVRAM record found elsewhere is circumstantial.
 * Run 115's dump showed two property-record sets in the low 2 GiB, one at
 * 0x775e8xxx carrying the 512 KiB store and one at 0x8ec00xxx carrying the
 * geometry but no store property at all; run 114 and run 117 found no record
 * anywhere in the configured spans, because the firmware's tree moves from run
 * to run (0x775e97d8, 0x777f97d8) and a hardcoded span is a snapshot of one
 * boot. */
static void vmapple_nvram_boot_tree(const uint8_t *args)
{
    uint64_t pa = ldq_le_p(args + 0x60) - ldq_le_p(args + 8) +
                  ldq_le_p(args + 16);
    uint64_t len = ldl_le_p(args + 0x68);
    typeof(nvram_cur) save = nvram_cur;
    gint64 save_last = nvram_last_us;

    nvram_boot_span.from = pa;
    nvram_boot_span.to = pa + ROUND_UP(len, 16 * KiB);
    nvram_boot_only = true;
    nvram_cur.span = 0;
    nvram_cur.off = 0;
    nvram_cur.running = false;
    nvram_last_us = 0;            /* the one-shot is not throttled */
    warn_report("vmapple: the device tree the kernel was handed is at gpa 0x%"
                PRIx64 " (%" PRId64 " bytes, rounded up to 0x%" PRIx64 "): "
                "searching that rather than a span that happened to hold a "
                "copy in some other boot", pa, len, nvram_boot_span.to - pa);
    vmapple_nvram_geometry();
    nvram_boot_only = false;
    nvram_cur = save;
    nvram_last_us = save_last;
}

/* MBOOT_NVRAM_WHERE="from:to[,from:to]" replaces the spans the sweep searches.
 * Why this exists: the firmware's tree copy moves from run to run, and in run
 * 114 the copy was inside NEITHER configured span - the sweep announced itself
 * and found nothing, which from outside is indistinguishable from a copy that
 * does not exist. The address comes from measuring, not guessing: a live dump
 * (scripts/guest-ram.py) scanned offline (scripts/nvram-records.py) says where
 * the records are this run, and this knob applies it without a rebuild. Run 115
 * measured two sets, at 0x775e8xxx and 0x8ec00xxx - and the second one has the
 * geometry properties but no store property at all. */
static const VmappleSpan *vmapple_nvram_spans(unsigned *n)
{
    static VmappleSpan over[4];
    static unsigned nover, tried;
    const char *w = getenv("MBOOT_NVRAM_WHERE");

    if (w && *w && !tried) {
        gchar **parts = g_strsplit(w, ",", -1);
        gchar **it;

        tried = 1;
        for (it = parts; *it && nover < 4; it++) {
            gchar *colon = strchr(*it, ':');

            if (!colon) {
                continue;
            }
            over[nover].from = g_ascii_strtoull(*it, NULL, 0);
            over[nover].to = g_ascii_strtoull(colon + 1, NULL, 0);
            nover++;
        }
        g_strfreev(parts);
    }
    if (nvram_boot_only) {
        *n = 1;
        return &nvram_boot_span;
    }
    *n = nover ? nover : G_N_ELEMENTS(vmapple_nvram_where);
    return nover ? over : vmapple_nvram_where;
}

int vmapple_nvram_geometry(void)
{
    VMAppleMachineState *vms = VMAPPLE_MACHINE(qdev_get_machine());
    bool fix = g_str_equal(getenv("MBOOT_NVRAM_FIX") ?: "", "1");
    static unsigned calls;
    bool all = (g_str_equal(getenv("MBOOT_NVRAM_ALL") ?: "", "1") &&
                calls >= 2);
    int64_t t0 = g_get_monotonic_time();

    if (g_str_equal(getenv("MBOOT_NVRAM_SKIP") ?: "", "1")) {
        return 0;
    }
    int seen = 0, i, j;

    /* Searching all of guest memory costs 30 s or more with the main loop
     * held, which is long enough for a guest driver to time out (run 60), so
     * it is asked for separately and only ever on a later pass - by which the
     * restore has either reached its NVRAM checkpoint or given up on it. What
     * it is for: the two spans are where a tree copy has been seen, not the
     * only place one can be, and a copy that declares a zero geometry would
     * explain a probe that fails in a kernel whose other copies look fine. */
    calls++;

    /* One window per call, and a cursor to resume from. A full sweep is 34 MB
     * searched by five needles, which is 170 MB of memmem, and even that much
     * with the main loop held was enough to stop the ramdisk ever reaching the
     * bus: run 102 with the pass off connected to restored 24 s after the
     * kernelcache, run 104 with the pass over these two smaller spans never got
     * there at all in ten minutes of patience. So the work is chopped, the
     * window is 2 MB - about 10 ms of searching per needle - and the poll timer
     * calls this again for the next one. A sweep spans ticks rather than owning
     * one. */
    static unsigned sweeps;
    unsigned nwhere;
    const VmappleSpan *where = vmapple_nvram_spans(&nwhere);
    const unsigned nspans = all ? 1 : nwhere;
    const uint64_t memend =
        vms->memmap[VMAPPLE_MEM].base + MACHINE(vms)->ram_size;
    uint64_t span_end[4];
    const uint64_t WINDOW = 2u << 20;

    for (i = 0; i < (int)nspans; i++) {
        span_end[i] = all ? memend : where[i].to;
    }

    /* The first sweep runs at one window per tick. Afterwards the cursor keeps
     * wrapping forever, but slowly - one window every 40 ticks - because the
     * copy the *kernel* reads is not built until well after the point where the
     * first sweep has already finished, and a fixed number of sweeps means the
     * tree that actually gets read is the one that never gets looked at. At one
     * window per 40 ticks the cost is under five percent of the loop and a copy
     * that appears at any point is patched within a quarter of a minute. */
    /* Throttled on host time rather than on poll ticks: run 108 counted 760
     * sweeps in its first two minutes, which says the tick-based gate was not
     * gating (the function is not called once per tick the way the comment
     * assumed) and the guest was being searched continuously again. Half a
     * second between windows is a hard ceiling however often we are called: two
     * windows a second at ~36 ms each is well under a tenth of the loop, and a
     * whole sweep takes eight and a half seconds, which is fine for patching a
     * tree copy that appears late. */

    /* One window per half second of host time, unconditionally: the first sweep
     * included, because 17 windows back to back is still two thirds of a second
     * with the main loop held, and the tree the kernel reads is not read until
     * tens of seconds after this point anyway. */
    {
        gint64 now_us = g_get_monotonic_time();
        /* Once the store has been found and edited there is nothing left to
         * do except catch a copy that appears later (the ramdisk gets one of
         * its own, and the restore uploads a personalized tree), so the pass
         * slows to one window every five seconds. MBOOT_NVRAM_ONCE=1 stops it
         * outright. The reason this matters is measured: the pass holds the
         * main loop, the main loop is where the guest's USB model runs, and
         * runs 115 and 116 are the first two that never got the ramdisk onto
         * the bus after bootx while the pass was running - where runs 109 to
         * 114, same knobs, did. */
        gint64 gap = nvram_wrote_once ?
                     (g_str_equal(getenv("MBOOT_NVRAM_ONCE") ?: "", "1") ?
                      G_MAXINT64 : 5000000) : 500000;

        /* After the bootx frame the tree the kernel will read is already in
         * memory - iBoot has to have it ready before it jumps - and XNU reads
         * it within milliseconds of that jump, so half a second per window is
         * far too slow: run 132's graft landed a whole sweep later, at
         * 07:20:50, with the kernel's own NVRAM probe long past. The span that
         * holds that tree is 4 MiB, two windows, so with no gap at all an
         * append lands about 2 ms after the frame that armed it. */
        if (nvram_armed) {
            static int armed_ticks;

            gap = ++armed_ticks < 200 ? 0 : 500000;
        }

        if (nvram_last_us && now_us - nvram_last_us < gap) {
            return 0;
        }
        nvram_last_us = now_us;
    }

    if (!nvram_cur.running) {
        sweeps++;
        nvram_cur.running = true;
        nvram_cur.span = 0;
        nvram_cur.off = 0;
        nvram_explained_window = 0;
        if (hunt_at && (sweeps == hunt_at || sweeps == hunt_at * 3)) {
            nvram_hunt_copies("a while after the insert, when the kernel "
                              "should have made whatever copy it makes");
        }
        if (sweeps == 1 || sweeps % 200 == 0) {
            warn_report("vmapple: NVRAM sweep %d: searching %s in %u MiB "
                        "windows, one per poll tick to start with and then one "
                        "per 40 ticks forever after, because holding the main "
                        "loop any longer is enough to lose the ramdisk's USB "
                        "bring-up", sweeps,
                        all ? "all of guest RAM" : "the two spans where a "
                        "device-tree copy has been seen",
                        (unsigned)(WINDOW >> 20));
        }
    }

    for (i = nvram_cur.span; i < nspans; i++) {
        uint64_t from = all ? vms->memmap[VMAPPLE_MEM].base : where[i].from;
        uint64_t to;

        from += nvram_cur.off;
        to = MIN(span_end[i], from + WINDOW);
        uint8_t *ram = vmapple_ram(vms, from, to - from), *hit;
        uint64_t off;

        if (!ram) {
            if (to >= span_end[i]) {
                nvram_cur.span = i + 1;
                nvram_cur.off = 0;
            } else {
                nvram_cur.off += WINDOW;
            }
            break;
        }
                /* MBOOT_NVRAM_V3=insert: hand the kernel's copy of the tree
                 * the store record iBoot's own copy already has, by appending
                 * it to /chosen. See nvram_rec's comment for why the rename
                 * this replaces killed the ramdisk's NCM bring-up in runs 128
                 * to 132, and nvram_grow_tree for the walk that makes the
                 * append possible. Nothing here is modelled from the read: the
                 * record's bytes are the firmware's, its length is the
                 * firmware's, and its adler is the firmware's - the only part
                 * of iBoot's store header whose meaning is measured rather
                 * than assumed is the adler32 at +0x10, which run 127 showed
                 * equals adler32(store[0x14:0x80000]) over the store it sits
                 * in. Every guess this run does not have to make is a guess
                 * the next run can be asked about instead. */
        for (j = 0; j < G_N_ELEMENTS(vmapple_nvram_geom); j++) {
            const char (*name)[sizeof vmapple_nvram_geom[j].name] =
                &vmapple_nvram_geom[j].name;

            off = 0;
            while ((hit = memmem(ram + off, (to - from) - off, *name,
                                 sizeof *name)) != NULL) {
                uint64_t at = (hit - ram) + sizeof *name;
                uint32_t len = ldl_le_p(ram + at);
                uint32_t val = at + 4 <= to - from ? ldl_le_p(ram + at + 4) : 0;

                off = at;
                warn_report("vmapple: gpa 0x%" PRIx64 " (%s): %s is %" PRId32
                            " byte%s and says 0x%" PRIx32 "%s",
                            from + (hit - ram),
                            all ? "anywhere in guest memory" :
                            vmapple_nvram_where_label[i],
                            *name, len & INT32_MAX,
                            (len & INT32_MAX) == 1 ? "" : "s", val,
                            len & (uint32_t)0x80000000 ? ", top bit set" : "");
                seen++;
                if (g_str_equal(getenv("MBOOT_NVRAM_V3") ?: "", "insert")) {
                    nvram_explain(ram, to - from, hit - ram, from,
                                  vmapple_nvram_where_label[i], hit - ram);
                }
                /* MBOOT_NVRAM_BANK=0 forces the bank index, whatever it was.
                 * The reason to try it: the tree says nvram-bank-count 2 and
                 * nvram-bank-size 0x80000, which is two banks of 512 KiB, and
                 * the nvram-proxy-data property it hands over is exactly
                 * 0x80000 bytes - one bank - while naming the second one as
                 * current. A handler that indexes its buffer by the current
                 * bank reads past what it was given and finds it empty. */
                const char *bank = getenv("MBOOT_NVRAM_BANK");
                bool force_bank = bank && g_str_equal(*name,
                                                      "nvram-current-bank");
                if (force_bank && (len & INT32_MAX) == 4 &&
                    val != (uint32_t)strtoul(bank, NULL, 0)) {
                    stl_le_p(ram + at + 4,
                             const_le32((uint32_t)strtoul(bank, NULL, 0)));
                    warn_report("vmapple: gpa 0x%" PRIx64 " %s said 0x%x and "
                                "now says 0x%x: if the handler indexes its "
                                "512 KiB buffer by the current bank, it was "
                                "reading past the end of it", from + (hit - ram),
                                *name, val, (unsigned)strtoul(bank, NULL, 0));
                    val = (uint32_t)strtoul(bank, NULL, 0);
                }
                /* MBOOT_NVRAM_RAW=1 calls this property nvram-raw.
                 * The factory asks /chosen three questions, in this order:
                 * the geometry probe, IORegistryEntryFromPath(gIOADTPlane,
                 * "/chosen"), then getLength() on a property named
                 * "nvram-raw" - and the sentence it prints when that comes back
                 * empty is "NVRAM size is 0 bytes, possibly due to bad config
                 * with iBoot + xnu mismatch". This guest has no nvram-raw
                 * anywhere in 4 GiB; it has a nvram-proxy-data of exactly the
                 * size such a store would be. The name field is 32 bytes and
                 * the new name is shorter, so the rename is an in-place write
                 * of that field and nothing else moves: same length, same
                 * value, same tree. Two handler flavours exist in the kernel -
                 * one for a raw store and IONVRAMV3Handler for a proxy - so
                 * either this is what iBoot hands a real device, or it breaks
                 * the proxy path that the store arrived through in the first
                 * place. Both answers are worth one boot. */
                if (fix && (len & INT32_MAX) == 4 && val == 0 &&
                    vmapple_nvram_geom[j].want) {
                    stl_le_p(ram + at + 4,
                             const_le32(vmapple_nvram_geom[j].want));
                    warn_report("vmapple: gpa 0x%" PRIx64 " %s now says 0x%x: "
                                "if this is the copy the kernel reads, its "
                                "NVRAM probe has a geometry to build a store "
                                "from", from + (hit - ram), *name,
                                vmapple_nvram_geom[j].want);
                }
            }
        }
        for (j = 0; j < G_N_ELEMENTS(vmapple_nvram_store); j++) {
            const char (*name)[sizeof vmapple_nvram_store[j]] =
                &vmapple_nvram_store[j];
            char header[96] = "";

            off = 0;
            while ((hit = memmem(ram + off, (to - from) - off, *name,
                                 sizeof *name)) != NULL) {
                uint64_t at = (hit - ram) + sizeof *name;
                uint32_t len = ldl_le_p(ram + at);
                /* The value begins right after the length. The first cut of
                 * this report added MIN(len,24) to that, so every line it
                 * printed described the store from +0x18 on and the header -
                 * the magic, the size, the adler - never appeared in the log
                 * even after a write that was known to have landed. */

                uint64_t value = at + 4;
                int k;

                /* A store model has to be a store: only a property the size
                 * of one counts, so the 300 byte proxy this function itself
                 * grafts cannot become the model of a 512 KiB one. */
                if ((len & INT32_MAX) >= 0x1000 && value < to - from) {
                    nvram_proxy_len = MIN((size_t) (len & INT32_MAX),
                                          sizeof nvram_proxy);
                    nvram_proxy_len = MIN(nvram_proxy_len,
                                          (size_t) ((to - from) - value));
                    memcpy(nvram_proxy, ram + value, nvram_proxy_len);
                    /* And the whole record, when it is one that could be
                     * appended: name field, length word and value, byte for
                     * byte as the firmware wrote them. That is what
                     * MBOOT_NVRAM_V3=insert appends to the tree the kernel
                     * reads. The value is fetched by guest physical address
                     * rather than out of this window, because iBoot's own
                     * record does not fit inside a window: it sits at
                     * 0x775e97fc and its 0x80000 bytes run to 0x77669820,
                     * across the window edge at 0x77600000, so a
                     * window-bounded copy stashes nothing at all. */
                    if ((len & INT32_MAX) <= sizeof nvram_rec - 36) {
                        uint8_t *whole = vmapple_ram(vms, from + value,
                                                     len & INT32_MAX);

                        if (whole) {
                            memcpy(nvram_rec, hit, 36);
                            memcpy(nvram_rec + 36, whole, len & INT32_MAX);
                            nvram_rec_len = 36 + (len & INT32_MAX);
                            nvram_model_dump();
                            /* The model exists now. If a tree asked for it in
                             * an earlier pass - runs 144 to 146 all printed the
                             * slack and the refusal, eight store hits later -
                             * serve that request here rather than waiting for a
                             * sweep to come back around two minutes later. */
                            if (!nvram_wrote_once &&
                                !nvram_grow_other_spans(
                                    from, "the sweep that found the store, "
                                    "walked on the strength of finding it")) {
                                warn_report("vmapple: gpa 0x%" PRIx64 ": no "
                                            "tree in the other spans will take "
                                            "the record; falling back to the "
                                            "deferred append",
                                            from + (hit - ram));
                            }
                            if (nvram_pending_tree) {
                                warn_report("vmapple: gpa 0x%" PRIx64 ": the "
                                            "store model is now %zu bytes, and "
                                            "the tree at gpa 0x%" PRIx64 ", "
                                            "whose first 32 bytes read \"%s\", "
                                            "asked for it: appending there",
                                            from + (hit - ram), nvram_rec_len,
                                            nvram_pending_tree,
                                            nvram_hex32(nvram_pending_tree));
                                uint64_t asked = nvram_pending_tree;

                                if (nvram_grow_at(asked,
                                                  "the copy the kernel reads")) {
                                    nvram_armed = false;
                                    nvram_wrote_once = true;
                                }
                                /* Growing is not always possible and a tree
                                 * that said no will say no again: run 166 made
                                 * this same call 33 times against gpa
                                 * 0x78760000. The sweep that walks the asking
                                 * tree's own window is the one holding the
                                 * bytes, so it is the one that grows it. */
                                if (nvram_pending_tree == asked) {
                                    nvram_pending_tree = 0;
                                }
                            }
                        }
                    }
                }

                for (k = 0; k < 24 && value + k < to - from; k++) {
                    g_snprintf(header + strlen(header),
                               sizeof header - strlen(header),
                               "%s%02" PRIx8, k ? " " : "", ram[value + k]);
                }
                off = at;
                /* MBOOT_NVRAM_VERSION=<n> rewrites the header word at +0x14
                 * and recomputes the adler over the rest of the bank. Why that
                 * word: the handler branches on a version, takes the failure
                 * exit (0xe00002bc, "Unknown") unless it is 2, and the only
                 * small non-zero number in the whole 512 KiB store is the 1 at
                 * +0x14, two bytes past the adler that covers everything from
                 * there on. Either that 1 is the store's version and this
                 * kernel wants 2, or it counts something - and then this
                 * changes a count, which is also information. */
                {
                    const char *ver = getenv("MBOOT_NVRAM_VERSION");

                    if (ver && g_str_equal(*name, "nvram-proxy-data") &&
                        (len & INT32_MAX) >= 0x20) {
                        uint8_t *store = ram + at + 4;
                        size_t size = len & INT32_MAX;
                        uint32_t oword = ldl_le_p(store + 0x14);
                        uint32_t oadl = ldl_le_p(store + 0x10);
                        uint32_t nver = (uint32_t)strtoul(ver, NULL, 0);

                        stl_le_p(store + 0x14, const_le32(nver));
                        stl_le_p(store + 0x10,
                                 const_le32(vmapple_adler32(store + 0x14,
                                                            size - 0x14)));
                        warn_report("vmapple: gpa 0x%" PRIx64 " store header "
                                    "word at +0x14 said 0x%x and now says 0x%x; "
                                    "adler 0x%08x -> 0x%08x over the %zu bytes "
                                    "that follow it", from + (hit - ram),
                                    oword, nver, oadl,
                                    ldl_le_p(store + 0x10), size - 0x14);
                    }
                }
                /* MBOOT_NVRAM_W="off:value[,off:value]" writes u32 words into
                 * the store, at offsets measured from the start of its value,
                 * and recomputes the header adler over everything from +0x14 on.
                 * This exists because the code after the factory compares a word
                 * of the handler it just built against an expected size
                 * (`ldr w8, [x24, #8]; cmp w8, w22; b.ne` into the block that
                 * logs "NVRAM size is 0 bytes"), and the store the guest carries
                 * has a map header whose magic and name are there but whose size
                 * words after the name are all zero. Which of those words is the
                 * size is not knowable from the bytes - there are 47 non-zero
                 * bytes in 512 KiB - so the offsets get supplied, and the answer
                 * comes from whether the checkpoint stops failing. */
                {
                    const char *w = getenv("MBOOT_NVRAM_W");

                    if (w && (g_str_equal(*name, "nvram-proxy-data") ||
                              g_str_equal(*name, "nvram-raw")) &&
                        (len & INT32_MAX) >= 0x40) {
                        uint8_t *store = ram + at + 4;
                        size_t size = len & INT32_MAX;
                        guint32 oadl = ldl_le_p(store + 0x10);
                        gchar **parts = g_strsplit(w, ",", -1);
                        gchar **it;

                        for (it = parts; it && *it; it++) {
                            gchar *colon = strchr(*it, ':');
                            guint64 o, v;

                            if (!colon) {
                                continue;
                            }
                            o = g_ascii_strtoull(*it, NULL, 0);
                            v = g_ascii_strtoull(colon + 1, NULL, 0);
                            if (o + 4 > size) {
                                continue;
                            }
                            warn_report("vmapple: gpa 0x%" PRIx64 " store +0x%"
                                        G_GINT64_MODIFIER "x said 0x%08x, now "
                                        "0x%08x", from + (hit - ram), o,
                                        ldl_le_p(store + o), (guint32) v);
                            stl_le_p(store + o, const_le32((uint32_t) v));
                            nvram_wrote_once = true;
                        }
                        g_strfreev(parts);
                        /* MBOOT_NVRAM_ADLER=0 leaves the header alone. The
                         * reason to want that: the V3 header this kernel
                         * checks (0xfffffe00083bf3a0 compares the first word
                         * against 0x4E565633, which is "NVV3" read big-endian,
                         * and then wants the byte at +0x0e to be 1) may put a
                         * length or a size where the CHRP header keeps its
                         * adler, and recomputing over the top of a write is a
                         * quiet way of undoing it. */
                        if (!g_str_equal(getenv("MBOOT_NVRAM_ADLER") ?: "",
                                         "0")) {
                            stl_le_p(store + 0x10,
                                     const_le32(vmapple_adler32(
                                         store + 0x14, size - 0x14)));
                        }
                        warn_report("vmapple: gpa 0x%" PRIx64 " store adler "
                                    "0x%08x -> 0x%08x after the MBOOT_NVRAM_W "
                                    "writes", from + (hit - ram), oadl,
                                    ldl_le_p(store + 0x10));
                    }
                }
                if (g_str_equal(getenv("MBOOT_NVRAM_RAW") ?: "", "1") &&
                    g_str_equal(*name, "nvram-proxy-data")) {
                    static const char raw[] = "nvram-raw";
                    memset((void *)hit, 0, sizeof *name);
                    memcpy((void *)hit, raw, sizeof raw);
                    warn_report("vmapple: gpa 0x%" PRIx64 " renamed to "
                                "nvram-raw, still %" PRId32 " bytes at 0x%"
                                PRIx64 ": the factory's third question is "
                                "answered, and if this was the proxy's name to "
                                "keep, the store loses the path it came in by",
                                from + (hit - ram), len & INT32_MAX,
                                from + at + 4);
                }
                /* Reported from the record's own offset rather than from
                 * `hit`, the pointer memmem returned: run 121 printed this
                 * line 267538 times with a first field of 0xffff805be0200000
                 * - the host address of the RAM mapping, not a guest address -
                 * while the third field, computed as from + at + 4 from the
                 * same `from`, printed a sane 0x7898d7fc. Whatever the reason,
                 * a report that repeats once per 1.5 ms across a whole attempt
                 * is the sort of thing that holds the main loop the guest's USB
                 * model needs, so the count is capped as well as fixed. */
                static unsigned store_reports;
                if (store_reports++ < 8) {
                warn_report("vmapple: gpa 0x%" PRIx64 " (%s): %s is %" PRId32
                            " byte%s at 0x%" PRIx64 ", starting %s - the store "
                            "itself, not its geometry", from + at - sizeof *name,
                            all ? "anywhere in guest memory" :
                            vmapple_nvram_where_label[i],
                            *name, len & INT32_MAX,
                            (len & INT32_MAX) == 1 ? "" : "s",
                            from + at + 4, len & INT32_MAX ? header : "(empty)");
                }
                seen++;
            }
        }

                /* MBOOT_NVRAM_V3=<property[,property...]> renames a property
                 * that the kernel's copy of /chosen already carries into the
                 * `nvram-proxy-data` the store actually arrives through, and
                 * fills it with the store header iBoot uses.
                 *
                 * Why this and not the nvram-raw rename that every earlier run
                 * did: the tree was parsed to its own grammar instead of
                 * inferred from a flat scan - a node is [u32 nprops][u32
                 * nchildren] followed by that many property records and then
                 * that many child nodes, which is how run 115's copy at gpa
                 * 0x8ec00000 parses cleanly to its own end 54664 bytes later -
                 * and the parse answers two questions a flat scan cannot: which
                 * node a property belongs to, and what iBoot's own live copy
                 * holds. It holds, in /chosen: nvram-bank-size 0x80000,
                 * nvram-bank-count 2, nvram-current-bank 1, and
                 * `nvram-proxy-data` 524288 bytes - the whole store, inline in
                 * the tree, beginning with "3VVN", "nvram", 0x00010000,
                 * adler32(store[0x14:size]), 1, 0, 0, 0x5ffe5b71, "common". It
                 * has no nvram-raw anywhere in /chosen. Runs 109 to 126 all
                 * failed ramrod_wait_for_nvram after grafting an nvram-raw in:
                 * the copy iBoot works with does not have one.
                 *
                 * The header is copied from the firmware's own store rather
                 * than written field by field, because only one field of it is
                 * understood: the word at +0x10 is adler32 over [0x14, size),
                 * measured rather than assumed - adler32(store[0x14:0x80000])
                 * is exactly the 0x084e0e03 sitting there. The word at +0x20,
                 * 0x5ffe5b71, is not crc32 of that same range and its meaning
                 * is unknown, so it is carried along as the firmware wrote it
                 * and only the adler is recomputed for the shorter store.
                 *
                 * The geometry is rewritten to match: bank-size := the
                 * property's length, bank-count := 1, current-bank := 0. Two
                 * reasons. iBoot's copy keeps the property length equal to
                 * bank-size, so keeping them equal keeps the two copies the
                 * same shape. And a handler that believes the geometry indexes
                 * a 512 KiB store: iBoot's store carries a live variable
                 * record at +0x60000 ("system", "auto-boot=false"), so offsets
                 * that large are real and reachable, and a write at one of
                 * them from a proxy 300 bytes long would scribble over the
                 * rest of the tree. MBOOT_NVRAM_V3_GEOM=keep leaves the
                 * geometry alone, to test the other reading.
                 *
                 * The default sacrifice is bootp-response: 300 bytes,
                 * chosen's largest property in the kernel's copy, and the
                 * leftover of a DHCP exchange from another life. A new
                 * property cannot be inserted without shifting the rest of the
                 * tree and 512 KiB has nowhere to go, so the value has to be an
                 * existing one that nothing on this path reads. The other big
                 * ones are in the tree for a reason - firmware-version and
                 * boot-manifest-hash are read by the restore, osenvironment by
                 * the installer - so the choice is a knob, and a list: the
                 * first name the copy actually has is used. */

                {
                    const char *give = getenv("MBOOT_NVRAM_V3");

                    if (nvram_armed && give && *give &&
                        !g_str_equal(give, "insert")) {
                        static const char geom32[32] = "nvram-bank-size";
                        static const char store32[32] = "nvram-proxy-data";
                        /* The header of iBoot's own store, measured at gpa
                         * 0x775e97fc in run 115, for the case where this boot
                         * has not walked past a real store yet. */
                        static const uint8_t measured[] = {
                            0x33, 0x56, 0x56, 0x4e, 0x6e, 0x76, 0x72, 0x61,
                            0x6d, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00,
                            0x03, 0x0e, 0x4e, 0x08, 0x01, 0x00, 0x00, 0x00,
                            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                            0x71, 0x5b, 0xfe, 0x5f, 0x63, 0x6f, 0x6d, 0x6d,
                            0x6f, 0x6e,
                        };
                        const uint8_t *src = measured;
                        size_t src_len = sizeof measured;
                        gchar **want = g_strsplit(give, ",", -1);
                        gchar **it;

                        if (nvram_proxy_len) {
                            src = nvram_proxy;
                            src_len = nvram_proxy_len;
                        }
                        /* Only in a copy that has the geometry and no store.
                         * That is the discriminator between the two trees a
                         * booted guest carries: iBoot's live copy carries
                         * nvram-proxy-data (the store, because iBoot owns
                         * NVRAM) and the copy the restore uploads - the one
                         * the kernel is handed - carries the three geometry
                         * properties and no store at all. Runs 115, 116, 119
                         * and 121 each edited iBoot's copy, which already had
                         * a store, and in the three that got as far as bootx
                         * the ramdisk never came back onto the bus. */
                        if (!memmem(ram, to - from, geom32, sizeof geom32) ||
                            memmem(ram, to - from, store32, sizeof store32)) {
                            g_strfreev(want);
                            want = NULL;
                        }
                        for (it = want; it && *it; it++) {
                            uint8_t needle[32] = { 0 };
                            uint8_t *ght;
                            uint8_t *val;
                            uint32_t plen;
                            uint64_t at;
                            /* ght rather than hit, and at rather than off:
                             * this block sits inside the store-record loop,
                             * whose cursor lives in those two names. Run 121
                             * printed its store report 267538 times because a
                             * nested search clobbered the cursor and re-found
                             * the same record forever. */
                            if (strlen(*it) >= sizeof needle) {
                                continue;
                            }
                            memcpy(needle, *it, strlen(*it));
                            ght = memmem(ram, to - from, needle,
                                         sizeof needle);
                            if (!ght) {
                                continue;
                            }
                            at = (ght - ram) + sizeof needle;
                            plen = ldl_le_p(ram + at) & INT32_MAX;
                            val = ram + at + 4;
                            /* 0x40 is the floor because the header runs to
                             * +0x2c and adler32 is taken from +0x14: below
                             * that there is nothing valid to write. */
                            if (plen < 0x40 || at + 4 + plen > to - from) {
                                continue;
                            }
                            /* The rename is a write to the 32 byte name field
                             * and nothing else moves: same length, same
                             * position in the node's property list, and the
                             * node's own [nprops] count still describes what
                             * follows it. */
                            memset(ght, 0, sizeof needle);
                            memcpy(ght, store32, sizeof store32);
                            memset(val, 0, plen);
                            memcpy(val, src, MIN(plen, src_len));
                            /* Then the two words the kernel's own probe
                             * compares, whichever format the firmware wrote.
                             * The check at 0xfffffe00083bf3a0 wants the first
                             * word to read 0x4e565633 - "3VVN" in memory -
                             * and the byte at +0x0e to be 1. A version-2
                             * store (run 127's own: 5a 82 02 00, a checksum
                             * then version 2, then "nvram\0") carries
                             * neither, and a store built from it would be
                             * rejected before anything else in it is looked
                             * at. Run 115's dump showed the 3VVN shape
                             * because patch 0038 had written that header; the
                             * two fields here are the ones measured there.
                             * MBOOT_NVRAM_V3_V2=1 leaves the firmware's words
                             * alone, for the reading that this kernel takes
                             * version 2 stores as they come. */
                            if (!g_str_equal(getenv("MBOOT_NVRAM_V3_V2") ?: "",
                                             "1")) {
                                stl_le_p(val, 0x4e565633);
                                stl_le_p(val + 0x0c, 0x00010000);
                            }
                            /* The size. This is the field that killed runs
                             * 128 and 129: the copied header keeps the
                             * firmware's version-2 name field at +0x04, which
                             * reads 0x6172766e - "nvrn" - as a length, and
                             * the kernelcache's probe compares that word
                             * against the property's own length and then, on
                             * a store it believes is 1.6 GB, moves memory
                             * around. The ramdisk died before its USB driver
                             * enumerated in both runs (no NCM rename fired,
                             * and the guest came back on the bus as
                             * 05ac:1227, recovery mode), which is the shape
                             * of an early kernel death rather than a
                             * network failure. MBOOT_NVRAM_V3_SIZE=keep leaves
                             * the firmware's word there for a run that wants
                             * the claim tested that +0x04 is not a size. */
                            if (!g_str_equal(getenv("MBOOT_NVRAM_V3_SIZE") ?: "",
                                             "keep")) {
                                stl_le_p(val + 0x04, const_le32((uint32_t) plen));
                            }
                            /* The adler is taken over [0x14, property
                             * length): run 127 measured that rule against the
                             * firmware's own untouched store, where
                             * adler32(store[0x14:0x80000]) equalled the word
                             * at +0x10. It has to be recomputed here not
                             * because the magic and version above sit inside
                             * that range - they do not, they are below it -
                             * but because the length being described has
                             * changed from the firmware's 0x80000 to this
                             * property's own. MBOOT_NVRAM_ADLER=0 keeps the
                             * copied value instead. */
                            if (!g_str_equal(getenv("MBOOT_NVRAM_ADLER") ?: "",
                                             "0")) {
                                stl_le_p(val + 0x10,
                                         const_le32(vmapple_adler32(
                                             val + 0x14, plen - 0x14)));
                            }
                            if (!g_str_equal(getenv("MBOOT_NVRAM_V3_GEOM") ?:
                                             "", "keep")) {
                                static const char *geomname[3] = {
                                    "nvram-bank-size",
                                    "nvram-bank-count",
                                    "nvram-current-bank",
                                };
                                uint32_t geomwant[3] = { plen, 1, 0 };
                                int k;

                                for (k = 0; k < 3; k++) {
                                    uint8_t pad[32] = { 0 };
                                    uint8_t *rec;

                                    memcpy(pad, geomname[k],
                                           strlen(geomname[k]));
                                    rec = memmem(ram, to - from, pad,
                                                 sizeof pad);
                                    if (!rec) {
                                        continue;
                                    }
                                    rec = ram + (rec - ram) + sizeof pad;
                                    if ((ldl_le_p(rec) & INT32_MAX) == 4) {
                                        stl_le_p(rec + 4,
                                                 const_le32(geomwant[k]));
                                    }
                                }
                            }
                            /* Not nvram_wrote_once on its own: the sweep has
                             * to keep running so that the verification shows
                             * up in the same log - the next pass reporting the
                             * store this one now has, and the geometry lines
                             * saying 0x12c / 0x1 / 0x0 - and so that a third
                             * copy of the tree, if one appears, gets the same
                             * treatment. A tree already grafted cannot be
                             * grafted again, because this block's own gate
                             * forbids a window with a store in it. Run 127 put
                             * MBOOT_NVRAM_ONCE=1 on the command line and the
                             * sweep stopped after the firmware's span and
                             * before the span the uploaded tree sits in; runs
                             * 109 to 114 and 126 ran the sweep throughout and
                             * all of them reached the bus. */
                            if (g_str_equal(getenv("MBOOT_NVRAM_ONCE") ?: "",
                                            "1")) {
                                nvram_wrote_once = true;
                            }
                            warn_report("vmapple: gpa 0x%" PRIx64 " %s is now "
                                        "a %" PRIu32 " byte nvram-proxy-data "
                                        "store, modelled byte for byte on the "
                                        "firmware's own (header %s, adler "
                                        "0x%08x recomputed over the %u bytes "
                                        "that follow +0x14, geometry %s): the "
                                        "copy the kernel was handed has NVRAM "
                                        "geometry and no store, and the copy "
                                        "iBoot works with has exactly this and "
                                        "no nvram-raw",
                                        from + (ght - ram), *it, plen,
                                        nvram_proxy_len ? "stashed from the "
                                                        "firmware's store" :
                                                        "measured in run 115",
                                        ldl_le_p(val + 0x10), plen - 0x14,
                                        g_str_equal(getenv(
                                            "MBOOT_NVRAM_V3_GEOM") ?: "",
                                            "keep") ? "left alone" :
                                            "set to match the store");
                            break;
                        }
                        g_strfreev(want);
                    }
                }


        /* One window per call, then the cursor remembers where it got to. This
         * is the whole point of the change: the sweep must not own a poll tick,
         * because the poll tick is where the emulated USB device model gets to
         * run and the ramdisk is enumerating at exactly this moment. */
        if (to >= span_end[i]) {
            nvram_cur.span = i + 1;
            nvram_cur.off = 0;
        } else {
            nvram_cur.off += WINDOW;
        }
        break;
    }

    nvram_cur.running = nvram_cur.span < nspans;

    /* What the pass costs the guest. The scan is a memmem over the spans, run
     * with the main loop held - and the main loop is where the emulated USB
     * device model lives, which is the thing the ramdisk is trying to talk to
     * at exactly this moment in its boot. Run 93, the one attempt that reached
     * the restore checkpoints, predates this pass; runs 96 onward, every one of
     * which has it, have not had the guest come back onto the bus at all. That
     * is not proof, so the cost is measured rather than guessed, and
     * MBOOT_NVRAM_SKIP=1 makes the pass a no-op for a control run. */
    {
        static unsigned reports;

        if ((seen || !nvram_cur.running) && reports < 40) {
            reports++;
            warn_report("vmapple: the NVRAM pass looked at %u record%s in this "
                        "window and held the main loop for %" PRId64 " ms",
                        seen, seen == 1 ? "" : "s",
                        (g_get_monotonic_time() - t0) / 1000);
        }
    }
    if (!seen && !nvram_cur.running) {
        warn_report("vmapple: no padded NVRAM property record in the spans a "
                    "device-tree copy has been seen in: a kernel reading these "
                    "copies has no geometry and no store to build a service "
                    "from");
    }
    return seen;
}

#ifndef CONFIG_HVF
/*
 * The same hand-off, caught without a hypervisor.
 *
 * HVF write-protects the guest's RAM: the first instruction fetched from it
 * is iBoot's last word before the kernel, and at that moment the kernel is
 * resident and x0 holds XNU's boot_args, so the two patches of the kernel
 * cache and of its device tree can be applied before a single kernel
 * instruction has run. TCG has no such trap. It keeps each vCPU's registers
 * in CPUState where the main loop can read them under the BQL, and this
 * machine runs some orders of magnitude slower than that check costs, so
 * poll for it instead: x0 holding boot_args version 2 and pc inside the
 * kernel image is the same test the fault makes.
 *
 * The interval bounds how much of the kernel runs before DoNotUseSEP and the
 * paravirtualized spin waits are patched out, so keep it short; both patches
 * are idempotent and cost nothing once applied, and neither is large.
 */
#define VMAPPLE_HANDOFF_POLL_MS 1

static void vmapple_handoff_poll(void *opaque)
{
    VMAppleMachineState *vms = opaque;
    CPUState *cs;
    CPUARMState *env = NULL;
    uint64_t base = 0, top = 0;
    uint8_t *args = NULL, *kernel = NULL;

    /* XNU's boot_args, version 2: physBase and topOfKernelData.
     *
     * Ask every vCPU, not the first one. Under HVF the write fault says which
     * CPU fetched the first kernel instruction, so the test there is handed the
     * right registers; a poll has to find that CPU itself, and the firmware may
     * have been running on any of them. Testing first_cpu alone misses the
     * hand-off completely on an SMP guest - which it has: nothing behind this
     * point, not DoNotUseSEP nor the device-tree property the NCM driver wants
     * nor the spin-wait patch, has ever run in a TCG run of this machine. */
    /* Has this test ever been right? Nothing behind it has printed a word in
     * any run of this machine, so say what the registers actually hold while
     * the search is still failing. Bounded and rare on purpose: once every
     * five seconds of guest time, four times.
     *
     * Polls are counted in guest clock ticks of VMAPPLE_HANDOFF_POLL_MS, which
     * is guest time rather than host time under TCG. */
    static uint64_t polls;
    bool report = ++polls % 5000 == 0 && polls <= 20000;

    bool kernel_seen = false;

    CPU_FOREACH(cs) {
        CPUARMState *e = &ARM_CPU(cs)->env;
        uint16_t version = 0xffff;

        if (is_a64(e) && e->pc >= 0xfffffe0000000000ULL) {
            kernel_seen = true;
        }
        args = vmapple_ram(vms, e->xregs[0], 0x70);
        if (args) {
            version = lduw_le_p(args + 2);
        }
        if (report) {
            warn_report("vmapple: hand-off poll #%llu: CPU %d pc=0x%" PRIx64
                        " x0=0x%" PRIx64 " boot_args_version=%u%s",
                        (unsigned long long)polls, cs->cpu_index, e->pc,
                        e->xregs[0], version,
                        args ? "" : " (x0 is not RAM this machine has)");
        }
        if (args && version == 2) {
            base = ldq_le_p(args + 16);
            top = ldq_le_p(args + 32);
            kernel = base < top ? vmapple_ram(vms, base, top - base) : NULL;
            if (report) {
                warn_report("vmapple: hand-off poll #%llu: CPU %d would need "
                            "pc in [0x%" PRIx64 ", 0x%" PRIx64 ")",
                            (unsigned long long)polls, cs->cpu_index, base, top);
            }
            if (kernel && is_a64(e) && e->pc >= base && e->pc < top) {
                env = e;
                break;
            }
        }
        args = NULL;
    }

    if (!env) {
        /* A weaker test that does hold under TCG: some vCPU executing at a
         * kernel virtual address means XNU is up. The hand-off itself is never
         * caught - x0 holds boot_args for a single instruction, and a 1 ms
         * sample never lands in that window, as the poll's own register dumps
         * show - so nothing behind the hand-off has ever run in a run of this
         * machine: not DoNotUseSEP, not the NCM rename, not the paravirtualized
         * spin-wait patch. The property searches do not need the hand-off,
         * because they search guest RAM by name rather than catching a moment,
         * so run the NVRAM pass on the weaker test: once as soon as a kernel
         * address is seen, and then once a minute of guest time, by which the
         * ramdisk has had its own copy of the tree built. */
        /* Every tick, not three times a boot: the pass is now one window of a
         * sweep it carries across ticks, so it is the pass itself that decides
         * when a sweep starts (three per boot, then it stops being called) and
         * when the boot is done with. */
        if (kernel_seen) {
            vmapple_nvram_geometry();
        } else {
            /* The gate used to be "some vCPU is executing at a kernel virtual
             * address", which says XNU is up. That is the wrong moment for
             * what this pass now does: iBoot's own tree, where the model for a
             * store is taken from, exists from early in the boot, and the copy
             * the restore uploaded exists from the moment the upload lands.
             * Both are earlier than any kernel address, and a graft that waits
             * for one happens after the kernel has read the tree - which is
             * what the gap change above is for. */
            vmapple_nvram_geometry();
        }
        /* Still in iBoot, or in XNU with x0 somewhere else */
        timer_mod(vms->handoff, qemu_clock_get_ms(QEMU_CLOCK_VIRTUAL) +
                  VMAPPLE_HANDOFF_POLL_MS);
        return;
    }

    /* The catch has to be worth reading about, and it has to be worth acting
     * on. Run 385 is the first TCG run of this machine where the test came
     * true: the boot arguments it read gave a device tree at gpa 0x777f0000
     * 556512 bytes long, and the NVRAM pass then found the store and the
     * geometry records inside that span. Run 383's test came true too and gave
     * a tree at gpa 0x27d01caa0 that is 1075454248 bytes long: x0 pointing at
     * something that merely reads as version 2, with pc inside the resulting
     * [base, top). Same test, one real and one false, and acting on the false
     * one hands vmapple_skip_pac_waits() a gigabyte of memory that is not the
     * kernel to poke nops into, and vmapple_no_sep() a tree to write a
     * /filesystems node into. So print the numbers and refuse the ones that
     * cannot be this machine's. A refusal re-arms the timer and asks again:
     * "one hand-off per boot" describes the real hand-off and says nothing
     * about where a false one leaves the search. And ask each patch what it
     * decided - vmapple_no_sep() has five ways out and printed nothing from any
     * of them, which is why a graft that never landed looked like a pass that
     * never ran. */
    {
        uint64_t ram_base = vms->memmap[VMAPPLE_MEM].base;
        uint64_t ram_top = ram_base + MACHINE(vms)->ram_size;
        uint64_t dtp = ldq_le_p(args + 0x60) - ldq_le_p(args + 8) +
                       ldq_le_p(args + 16);
        uint64_t dtl = ldl_le_p(args + 0x68);
        const char *why;
        unsigned sites;

        if (base < ram_base || top > ram_top || top <= base ||
            top - base > MACHINE(vms)->ram_size ||
            dtp < ram_base || dtp + dtl > ram_top || dtl >= 16 * MiB) {
            warn_report("vmapple: hand-off poll #%llu: CPU %d passes the test on"
                        " numbers that cannot be this machine's kernel: kernel"
                        " [0x%" PRIx64 ", 0x%" PRIx64 ") is %" PRIu64 " MiB and"
                        " the device tree would be gpa 0x%" PRIx64 " of %" PRIu64
                        " bytes, in RAM 0x%" PRIx64 "..0x%" PRIx64 ": not"
                        " patching, and asking again",
                        (unsigned long long)polls, cs->cpu_index, base, top,
                        (uint64_t)((top - base) / MiB), dtp, dtl,
                        ram_base, ram_top);
            timer_mod(vms->handoff, qemu_clock_get_ms(QEMU_CLOCK_VIRTUAL) +
                      VMAPPLE_HANDOFF_POLL_MS);
            return;
        }
        warn_report("vmapple: hand-off caught at poll #%llu: CPU %d pc=0x%" PRIx64
                    " kernel [0x%" PRIx64 ", 0x%" PRIx64 ") boot_args at guest"
                    " 0x%" PRIx64 ", device tree gpa 0x%" PRIx64 " (%" PRIu64
                    " bytes)",
                    (unsigned long long)polls, cs->cpu_index, env->pc, base, top,
                    env->xregs[0], dtp, (uint64_t)dtl);
        why = vmapple_no_sep(vms, args);
        sites = vmapple_skip_pac_waits(kernel, top - base);
        warn_report("vmapple: hand-off: /filesystems DoNotUseSEP %s; the"
                    " paravirtualized spin waits: %u site(s) turned to nop",
                    why ? why : "grafted", sites);
    }

    vmapple_nvram_boot_tree(args);
    vmapple_ncm_self_configure(NULL);
    vmapple_usb_configuration(NULL);
    vmapple_nvram_geometry();

    /* One hand-off per boot: the firmware asks once, and does not again. */
}
#endif /* !CONFIG_HVF */

/*
 * The pass that names the guest's USB device configuration, on the machine's own
 * clock.
 *
 * vmapple_usb_configuration() is called at the hand-off and from the vUSB
 * device's scan timer - but that timer is armed by a word from the restore
 * bridge (vusb_link_frame, the host event that says the ramdisk has just gone
 * across), so in a boot of an installed system, where no bridge is attached, the
 * property is never rewritten and the guest keeps presenting the platform
 * default. Run 416 showed exactly that: MBOOT_ADT_CONFIGURATION=muxNcmAux in the
 * process environment, the pass never reached the tree, and the descriptor on the
 * wire was run 413's byte for byte.
 *
 * So the machine asks on its own, on the real clock rather than the guest's: the
 * guest's clock runs about 41.7x this machine's (logs/guest-clock-runs384-388.txt),
 * so a virtual-time gap of five seconds is a fifth of a second here, which is not
 * what a gap is for. Each pass costs a few hundred ms with the main loop held -
 * the spans searched are 5 MiB and 64 MiB - which is why the gap is ten seconds
 * and the whole thing stops after eight minutes' worth of tries, which is how
 * long this boot takes to present its USB function (run 413: the function answered at
 * 300 s, having come up on the link at about 4.5 min). It does not stop
 * on a success: the guest re-presents its USB function whenever it latches the
 * link (run 414, about every twenty seconds), and a later copy of the tree is
 * still a copy.
 */
#define VMAPPLE_ADT_FIRST_MS 20000
#define VMAPPLE_ADT_GAP_MS 10000
#define VMAPPLE_ADT_TRIES 48

/* Overridable, because the two questions this pass can be asked are different
 * and want different schedules. To change what the guest presents, it has to run
 * early and often. To ask where the copies are, it has to run once, late, after
 * the guest has built everything - with MBOOT_NCM_SCAN_ALL=1, which is the slow
 * search of all of guest RAM and holds the main loop for 30-37 s, so it is a
 * question and not a habit. MBOOT_ADT_FIRST_S / _GAP_S / _TRIES, in seconds. */
static int vmapple_adt_env_s(const char *name, int def_s)
{
    const char *e = getenv(name);

    if (e && *e) {
        int v = atoi(e);

        if (v > 0) {
            return v;
        }
    }
    return def_s;
}

static QEMUTimer *vmapple_adt_timer;
static int vmapple_adt_tries;

static void vmapple_adt_timer_fire(void *opaque)
{
    bool live = false;
    int set = vmapple_usb_configuration(&live);
    int gsrp = vmapple_gsrp_percent(&live);

    if (set < 0 || gsrp < 0) {
        /* asked for a value that will not fit in the record's value area: one of
         * those is a permanent refusal, and repeating it every few seconds would
         * bury the rest of the log without changing the answer */
        return;
    }
    if (--vmapple_adt_tries > 0) {
        timer_mod(vmapple_adt_timer, qemu_clock_get_ms(QEMU_CLOCK_REALTIME) +
                  vmapple_adt_env_s("MBOOT_ADT_GAP_S",
                                    VMAPPLE_ADT_GAP_MS / 1000) * 1000);
    } else {
        warn_report("vmapple: the device-tree configuration pass stops here; if "
                    "the guest's USB device is still presenting the value it "
                    "started with, the copy it reads is outside the spans this "
                    "pass searches (MBOOT_NCM_SCAN_ALL=1 is the slow way to "
                    "find it)");
    }
}

static void vmapple_reset(void *opaque)
{
    VMAppleMachineState *vms = opaque;
    hwaddr base = vms->memmap[VMAPPLE_FIRMWARE].base;

    cpu_set_pc(first_cpu, base);
#ifdef CONFIG_HVF
    hvf_arm_exec_fault = vmapple_exec_fault;
    assert_hvf_ok(hv_vm_protect(vms->memmap[VMAPPLE_MEM].base,
                                MACHINE(vms)->ram_size,
                                HV_MEMORY_READ | HV_MEMORY_WRITE));
#else
    timer_mod(vms->handoff, qemu_clock_get_ms(QEMU_CLOCK_VIRTUAL) +
              VMAPPLE_HANDOFF_POLL_MS);
    if ((getenv("MBOOT_ADT_CONFIGURATION") && getenv("MBOOT_ADT_CONFIGURATION_OFF")
         == NULL) || (getenv("MBOOT_ADT_GSRP") && *getenv("MBOOT_ADT_GSRP"))) {
        int first = vmapple_adt_env_s("MBOOT_ADT_FIRST_S",
                                      VMAPPLE_ADT_FIRST_MS / 1000);
        int gap = vmapple_adt_env_s("MBOOT_ADT_GAP_S", VMAPPLE_ADT_GAP_MS / 1000);
        const char *t = getenv("MBOOT_ADT_TRIES");
        const char *e2 = getenv("MBOOT_ADT_FULL_EVERY");

        vmapple_adt_tries = (t && *t && atoi(t) > 0) ? atoi(t) : VMAPPLE_ADT_TRIES;
        if (!vmapple_adt_timer) {
            vmapple_adt_timer = timer_new_ms(QEMU_CLOCK_REALTIME,
                                             vmapple_adt_timer_fire, NULL);
        }
        timer_del(vmapple_adt_timer);
        timer_mod(vmapple_adt_timer,
                  qemu_clock_get_ms(QEMU_CLOCK_REALTIME) + first * 1000);
        warn_report("vmapple: on reset, arming the device-tree passes "
                    "(configuration-string, and gpu-sysmem-reserve-percent if "
                    "MBOOT_ADT_GSRP is set): %d tries, first at %d s and %d s "
                    "apart on the real clock, asking for the name %s, searching "
                    "%s. Only the first try and then every %d tries search the "
                    "spans, and every %d s of wall clock after that; the tries in "
                    "between re-check the records already located, because a span "
                    "sweep costs 119-386 ms of the main loop and that is a thing to "
                    "know before choosing a cadence: run 420 swept every 2 s and "
                    "its trace has no virtio-usb queue event at all where run 419 "
                    "at 10 s had 36, though 420 also attached its child earlier, "
                    "so the cadence is not proven guilty on its own",
                    vmapple_adt_tries, first, gap,
                    getenv("MBOOT_ADT_CONFIGURATION"),
                    g_str_equal(getenv("MBOOT_NCM_SCAN_ALL") ?: "", "1") ?
                    "all of guest RAM" : "the two spans a tree copy has been "
                    "seen in",
                    (e2 && *e2) ? atoi(e2) : VMAPPLE_ADT_FULL_EVERY,
                    gap * ((e2 && *e2) ? atoi(e2) : VMAPPLE_ADT_FULL_EVERY));
    }
#endif
}

static void mach_vmapple_init(MachineState *machine)
{
    VMAppleMachineState *vms = VMAPPLE_MACHINE(machine);
    MachineClass *mc = MACHINE_GET_CLASS(machine);
    const CPUArchIdList *possible_cpus;
    MemoryRegion *sysmem = get_system_memory();
    int n;
    unsigned int smp_cpus = machine->smp.cpus;
    unsigned int max_cpus = machine->smp.max_cpus;

    vms->memmap = memmap;
    machine->usb = true;

    possible_cpus = mc->possible_cpu_arch_ids(machine);
    assert(possible_cpus->len == max_cpus);
    for (n = 0; n < possible_cpus->len; n++) {
        Object *cpu;
        CPUState *cs;

        if (n >= smp_cpus) {
            break;
        }

        cpu = object_new(possible_cpus->cpus[n].type);
        object_property_set_int(cpu, "mp-affinity",
                                possible_cpus->cpus[n].arch_id, &error_fatal);

        cs = CPU(cpu);
        cs->cpu_index = n;

        numa_cpu_pre_plug(&possible_cpus->cpus[cs->cpu_index], DEVICE(cpu),
                          &error_fatal);

        if (object_property_find(cpu, "has_el3")) {
            object_property_set_bool(cpu, "has_el3", false, &error_fatal);
        }
        if (object_property_find(cpu, "has_el2")) {
            object_property_set_bool(cpu, "has_el2", false, &error_fatal);
        }
        object_property_set_int(cpu, "psci-conduit", QEMU_PSCI_CONDUIT_HVC,
                                &error_fatal);

        /*
         * macOS asks the hypervisor to program its pointer authentication
         * keys, through the paravirtualized calls SMCCC 0xC1000000 to
         * 0xC1000006. Hypervisor.framework answers them itself, without an
         * exit to QEMU, and programs no key: the guest runs on the keys
         * each CPU holds. The boot firmware sets them on the boot CPU
         * only, so start each CPU the guest powers on with the keys of
         * the CPU that powers it on, and all CPUs share them.
         *
         * Under TCG there is no other hypervisor to answer, and the calls do
         * not go away on their own: measured on this machine, iBootStage2
         * issued 0xC1000000 with its argument pages at 0x7409_8000 and
         * 0x740a_0000, and after that refused answer the run produced no more
         * exceptions, no more console output, and only a few dozen translated
         * blocks in two new regions. So ask this emulator to answer them too,
         * with what Hypervisor.framework is reported to give out: success, and
         * no key programmed.
         */
        object_property_set_bool(cpu, "cpu-on-copies-pauth-keys", true,
                                 &error_fatal);
        object_property_set_bool(cpu, "psci-answer-vmapple-pac", true,
                                 &error_fatal);

        /* Secondary CPUs start in PSCI powered-down state */
        if (n > 0) {
            object_property_set_bool(cpu, "start-powered-off", true,
                                     &error_fatal);
        }

        object_property_set_link(cpu, "memory", OBJECT(sysmem), &error_abort);
        qdev_realize(DEVICE(cpu), NULL, &error_fatal);
        object_unref(cpu);
    }

    memory_region_add_subregion(sysmem, vms->memmap[VMAPPLE_MEM].base,
                                machine->ram);

    create_gic(vms, sysmem);
    create_gicv2m(vms);
    create_bdif(vms, sysmem);
    create_pvpanic(vms, sysmem);
    create_aes(vms, sysmem);
    create_gfx(vms, sysmem, &error_fatal);
    create_uart(vms, VMAPPLE_UART, sysmem, serial_hd(0));
    create_rtc(vms);
    create_rtc_select(vms, sysmem);
    create_pcie(vms);

    create_gpio_devices(vms, VMAPPLE_GPIO, sysmem);

    vmapple_firmware_init(vms, sysmem);
    create_cfg(vms, sysmem, &error_fatal);

    /* connect powerdown request */
    vms->powerdown_notifier.notify = vmapple_powerdown_req;
    qemu_register_powerdown_notifier(&vms->powerdown_notifier);

    vms->bootinfo.ram_size = machine->ram_size;
    vms->bootinfo.board_id = -1;
    vms->bootinfo.loader_start = vms->memmap[VMAPPLE_MEM].base;
    vms->bootinfo.skip_dtb_autoload = true;
    vms->bootinfo.firmware_loaded = true;
    arm_load_kernel(ARM_CPU(first_cpu), machine, &vms->bootinfo);

    qemu_register_reset(vmapple_reset, vms);
}

static CpuInstanceProperties
vmapple_cpu_index_to_props(MachineState *ms, unsigned cpu_index)
{
    MachineClass *mc = MACHINE_GET_CLASS(ms);
    const CPUArchIdList *possible_cpus = mc->possible_cpu_arch_ids(ms);

    assert(cpu_index < possible_cpus->len);
    return possible_cpus->cpus[cpu_index].props;
}


static int64_t vmapple_get_default_cpu_node_id(const MachineState *ms, int idx)
{
    return idx % ms->numa_state->num_nodes;
}

static const CPUArchIdList *vmapple_possible_cpu_arch_ids(MachineState *ms)
{
    int n;
    unsigned int max_cpus = ms->smp.max_cpus;

    if (ms->possible_cpus) {
        assert(ms->possible_cpus->len == max_cpus);
        return ms->possible_cpus;
    }

    ms->possible_cpus = g_malloc0(sizeof(CPUArchIdList) +
                                  sizeof(CPUArchId) * max_cpus);
    ms->possible_cpus->len = max_cpus;
    for (n = 0; n < ms->possible_cpus->len; n++) {
        ms->possible_cpus->cpus[n].type = ms->cpu_type;
        ms->possible_cpus->cpus[n].arch_id =
            arm_build_mp_affinity(n, GICV3_TARGETLIST_BITS);
        ms->possible_cpus->cpus[n].props.has_thread_id = true;
        ms->possible_cpus->cpus[n].props.thread_id = n;
    }
    return ms->possible_cpus;
}

static bool vmapple_get_vgic_bases(const MachineState *ms,
                                   uint64_t *dist_base, uint64_t *redist_base)
{
    *dist_base = memmap[VMAPPLE_GIC_DIST].base;
    *redist_base = memmap[VMAPPLE_GIC_REDIST].base;
    return true;
}

static GlobalProperty vmapple_compat_defaults[] = {
    { TYPE_VIRTIO_PCI, "disable-legacy", "on" },
    /*
     * macOS XHCI driver attempts to schedule events onto even rings 1 & 2
     * even when (as here) there is no MSI(-X) support. Disabling interrupter
     * mapping in the XHCI controller works around the problem.
     */
    { TYPE_XHCI_PCI, "conditional-intr-mapping", "on" },
    /*
     * macOS 27's virtio PCI transport never starts a device whose
     * capabilities are linked from high offsets to low.
     */
    { "virtio-net-pci-base", "x-ascending-capabilities", "on" },
};

static char *vmapple_get_tablet(Object *obj, Error **errp)
{
    VMAppleMachineState *vms = VMAPPLE_MACHINE(obj);

    return g_strdup(vms->tablet);
}

static void vmapple_set_tablet(Object *obj, const char *value, Error **errp)
{
    VMAppleMachineState *vms = VMAPPLE_MACHINE(obj);
    ObjectClass *oc = object_class_by_name(value);

    if (!oc || object_class_is_abstract(oc) ||
        !object_class_dynamic_cast(oc, TYPE_USB_DEVICE)) {
        error_setg(errp, "tablet: '%s' is not a USB device", value);
        return;
    }
    g_free(vms->tablet);
    vms->tablet = g_strdup(value);
}

static char *vmapple_get_vusb_chardev(Object *obj, Error **errp)
{
    VMAppleMachineState *vms = VMAPPLE_MACHINE(obj);

    return g_strdup(vms->vusb_chardev);
}

static void vmapple_set_vusb_chardev(Object *obj, const char *value,
                                     Error **errp)
{
    VMAppleMachineState *vms = VMAPPLE_MACHINE(obj);

    g_free(vms->vusb_chardev);
    vms->vusb_chardev = g_strdup(value);
}

static void vmapple_machine_class_init(ObjectClass *oc, const void *data)
{
    MachineClass *mc = MACHINE_CLASS(oc);

    mc->init = mach_vmapple_init;
    mc->max_cpus = 32;
    mc->block_default_type = IF_VIRTIO;
    mc->no_cdrom = 1;
    mc->pci_allow_0_address = true;
    mc->minimum_page_bits = 12;
    mc->possible_cpu_arch_ids = vmapple_possible_cpu_arch_ids;
    mc->cpu_index_to_instance_props = vmapple_cpu_index_to_props;
#ifdef CONFIG_HVF
    mc->default_cpu_type = ARM_CPU_TYPE_NAME("host");
#else
    /*
     * The CPU a hypervisor would run the guest on does not exist without one:
     * under TCG this machine's own IDs are what the guest reads, so ask for
     * the model TCG describes as fully featured. -cpu max overrides it.
     */
    mc->default_cpu_type = ARM_CPU_TYPE_NAME("max");
#endif
    mc->get_default_cpu_node_id = vmapple_get_default_cpu_node_id;
    mc->get_vgic_bases = vmapple_get_vgic_bases;
    mc->default_ram_id = "mach-vmapple.ram";
    mc->desc = "Apple aarch64 Virtual Machine";

    compat_props_add(mc->compat_props, vmapple_compat_defaults,
                     G_N_ELEMENTS(vmapple_compat_defaults));

    object_class_property_add_str(oc, "tablet", vmapple_get_tablet,
                                  vmapple_set_tablet);
    object_class_property_set_description(oc, "tablet",
                                          "The USB pointing device: "
                                          "usb-vmapple-tablet (default), "
                                          "or another USB device such as "
                                          "usb-tablet");

    /* The chardev id cannot be a qdev link property on the device, because
     * -global cannot set link properties and the device is made by the machine;
     * naming it on the machine is what makes it settable from the command line. */
    object_class_property_add_str(oc, "vusb-chardev",
                                  vmapple_get_vusb_chardev,
                                  vmapple_set_vusb_chardev);
    object_class_property_set_description(oc, "vusb-chardev",
                                         "Id of a chardev connected to a process "
                                         "playing the USB host role on the "
                                         "installer link, for restoring a guest");
}

static bool vmapple_get_gfx(Object *obj, Error **errp)
{
    VMAppleMachineState *vms = VMAPPLE_MACHINE(obj);

    return vms->gfx;
}

static void vmapple_set_gfx(Object *obj, bool value, Error **errp)
{
    VMAppleMachineState *vms = VMAPPLE_MACHINE(obj);

    vms->gfx = value;
    vms->gfx_asked = true;
}

static void vmapple_instance_init(Object *obj)
{
    VMAppleMachineState *vms = VMAPPLE_MACHINE(obj);

    vms->irqmap = irqmap;
    /*
     * macOS drives Virtualization.framework's USB tablet with its own
     * driver, which takes smooth scrolling.
     */
    vms->tablet = g_strdup("usb-vmapple-tablet");

    vms->handoff = timer_new_ms(QEMU_CLOCK_VIRTUAL, vmapple_handoff_poll,
                               vms);

    object_property_add_uint64_ptr(obj, "uuid", &vms->uuid,
                                   OBJ_PROP_FLAG_READWRITE);
    object_property_set_description(obj, "uuid", "Machine UUID (SDOM)");

    vms->cfg_window = VMAPPLE_CONFIG_WINDOW_DEFAULT;
    object_property_add_uint32_ptr(obj, "cfg-window", &vms->cfg_window,
                                   OBJ_PROP_FLAG_READWRITE);
    object_property_set_description(obj, "cfg-window",
        "How many bytes at the config-page base answer as memory: the cfg "
        "device maps 0x10000 of them; anything above that, up to here, is "
        "backed by memory (default 0x10000: just what the device maps)");

    vms->select_window = VMAPPLE_RTC_SELECT_WINDOW_DEFAULT;
    object_property_add_uint32_ptr(obj, "select-window", &vms->select_window,
                                   OBJ_PROP_FLAG_READWRITE);
    object_property_set_description(obj, "select-window",
        "How many bytes at the rtc-select base answer: the device maps 0x4000 "
        "of them; anything above that, up to here, is backed by memory reading "
        "zero (default 0x4000: just what the device maps)");

    vms->gfx = object_class_by_name(VMAPPLE_GFX_TYPE) != NULL;
    object_property_add_bool(obj, "gfx", vmapple_get_gfx, vmapple_set_gfx);
    object_property_set_description(obj, "gfx",
        "Create a display device at the APV-GFX and APV-IOSFC windows. The "
        "default is measured from this binary rather than assumed: on where the "
        "front end was compiled in, off where it was not. With off, nothing "
        "realizes there: both windows are backed by zeroed memory and neither "
        "of their two irqs is wired");
}

static void vmapple_instance_finalize(Object *obj)
{
    VMAppleMachineState *vms = VMAPPLE_MACHINE(obj);

    timer_del(vms->handoff);
    timer_free(vms->handoff);

    g_free(vms->tablet);
}

static const TypeInfo vmapple_machine_info = {
    .name          = TYPE_VMAPPLE_MACHINE,
    .parent        = TYPE_MACHINE,
    .instance_size = sizeof(VMAppleMachineState),
    .class_init    = vmapple_machine_class_init,
    .instance_init = vmapple_instance_init,
    .instance_finalize = vmapple_instance_finalize,
};

static void machvmapple_machine_init(void)
{
    type_register_static(&vmapple_machine_info);
}
type_init(machvmapple_machine_init);


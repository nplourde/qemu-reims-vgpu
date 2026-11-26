/*
 * Devices specific to the VMApple machine type
 *
 * Copyright © 2023 Amazon.com, Inc. or its affiliates. All Rights Reserved.
 *
 * This work is licensed under the terms of the GNU GPL, version 2 or later.
 * See the COPYING file in the top-level directory.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#ifndef HW_VMAPPLE_VMAPPLE_H
#define HW_VMAPPLE_VMAPPLE_H

#define TYPE_APPLE_AES "apple-aes"

#define TYPE_VMAPPLE_BDIF "vmapple-bdif"

#define TYPE_VMAPPLE_CFG "vmapple-cfg"

#define TYPE_VMAPPLE_VIRTIO_BLK_PCI "vmapple-virtio-blk-pci"

/* Rename the device-tree property the NCM data interface wants, searching
 * guest memory: see hw/vmapple/vmapple.c. Safe to call more than once; the
 * second call finds the property already there and says so. */
/* Renames the property everywhere it is found in the spans it has been seen
 * in; returns how many copies were renamed and, through live, whether one of
 * them was the copy the running kernel reads (hw/vmapple/vmapple.c). */
int vmapple_ncm_self_configure(bool *live);

/* Rewrites the value of the device tree's `configuration-string` property in
 * the copies of the tree that live in RAM, which is what names the list of
 * interface drivers the guest's USB device builds: see the block above the
 * NVRAM geometry pass for what the names mean and why the length word is left
 * alone. Returns how many copies were set, and through live whether one was in
 * the span the NCM rename calls the live one. With no MBOOT_ADT_CONFIGURATION
 * in the environment it does nothing at all. */
int vmapple_usb_configuration(bool *live);

/* What the device-tree copies the kernel can read say about NVRAM: logs the
 * length and value each nvram-bank-* record carries, and with MBOOT_NVRAM_FIX=1
 * replaces a zero value with the geometry the store needs. See vmapple.c. */
int vmapple_nvram_geometry(void);

/* Called by the paravirtualised USB device the moment a bootx command crosses
 * the link to the bridge: the last instant at which the device-tree copy the
 * restore uploaded has not been read, and the first at which it exists at all.
 * See hw/vmapple/vmapple.c's NVRAM pass. */
void qemu_vmapple_nvram_arm(void);

#endif /* HW_VMAPPLE_VMAPPLE_H */
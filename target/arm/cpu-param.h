/*
 * ARM cpu parameters for qemu.
 *
 * Copyright (c) 2003 Fabrice Bellard
 * SPDX-License-Identifier: LGPL-2.0-or-later
 */

#ifndef ARM_CPU_PARAM_H
#define ARM_CPU_PARAM_H

#ifdef TARGET_AARCH64
# define TARGET_VIRT_ADDR_SPACE_BITS  52
#else
# define TARGET_VIRT_ADDR_SPACE_BITS  32
#endif

#ifdef CONFIG_USER_ONLY
# if defined(CONFIG_DARWIN_USER)
/*
 * A Darwin guest has 16 KiB pages and has always had them: the arm64 macOS
 * binaries in a restored seed are laid out on 16 KiB boundaries, the commpage
 * tells the guest that vm_page_size is 16384, and no macOS arm64 machine has
 * ever run a 4 KiB user page. So this is a fact about the guest and not a
 * tuning knob, and it is fixed here rather than varied.
 *
 * The VARY branch below exists to let a *Linux* guest match the host, and it
 * picks its default from the host; wiring a Darwin guest to that would hand it
 * 4 KiB pages on an x86 host, which is a guest whose page table disagrees with
 * every binary in it. A guest page larger than the host page is the supported
 * direction: see page_find_range_empty() in accel/tcg/user-exec.c, which has a
 * case for host_page_size <= TARGET_PAGE_SIZE, and ppc64 linux-user, which has
 * always run 64 KiB guest pages on a 4 KiB host.
 */
#  define TARGET_PAGE_BITS 14
# elif defined(TARGET_AARCH64) && defined(CONFIG_LINUX)
/* Allow user-only to vary page size from 4k */
#  define TARGET_PAGE_BITS_VARY
# else
#  define TARGET_PAGE_BITS 12
# endif
#else /* !CONFIG_USER_ONLY */
/*
 * ARMv7 and later CPUs have 4K pages minimum, but ARMv5 and v6
 * have to support 1K tiny pages.
 */
# define TARGET_PAGE_BITS_VARY
# define TARGET_PAGE_BITS_LEGACY 10
#endif /* !CONFIG_USER_ONLY */

#endif

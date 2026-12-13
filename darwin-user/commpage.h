/*
 * The Darwin commpage for aarch64 user mode: two pages of machine description
 * that a guest process reads instead of asking the kernel.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#ifndef DARWIN_USER_COMMPAGE_H
#define DARWIN_USER_COMMPAGE_H

#include <stdbool.h>
#include <stdint.h>

#include "cpu.h"

/*
 * osfmk/arm/cpu_capabilities.h:165-166.  The data page is the one XNU writes;
 * the read-only page holds the handful of fields the kernel migrates to a page
 * it never writes again (the page shifts, the kernel page shift, DEV_FIRM), and
 * a layout-version-1 binary reads only those from there.  Both are below the
 * main image and the stack, and both are inside the 47-bit user range a host
 * process can map, which is one of the reasons guest_base is 0 here.
 */
#define DARWIN_CP_DATA_ADDRESS   0xFFFFFC000ULL
#define DARWIN_CP_RO_ADDRESS     0xFFFFF4000ULL

/*
 * What darwin_commpage_init() published, kept so a trace or a later phase can
 * say what the page claims without reading guest memory.
 */
typedef struct DarwinCommpage {
    uint8_t page_shift;
    uint8_t ncpus;
    uint64_t memsize;
    uint8_t timebase_mode;
    uint64_t timebase_offset;
    uint64_t capabilities;
} DarwinCommpage;

/*
 * Map both pages and fill them, before the first guest instruction: dyld's
 * _mach_init reads the read-only page, and mach_absolute_time reads the mode
 * byte that selects which counter register to execute, so a half-filled page
 * is worse than no page.  ncpus and memsize are the values the guest is told
 * it has, from the caller's profile rather than from the host's.
 * Returns 0 and fills *cp, or -1 with *why naming the reason.
 */
int darwin_commpage_init(ARMCPU *cpu, uint8_t ncpus, uint64_t memsize,
                         DarwinCommpage *cp, const char **why);

/* One line per page, for -loader-trace. */
void darwin_commpage_trace(const DarwinCommpage *cp);

#endif /* DARWIN_USER_COMMPAGE_H */

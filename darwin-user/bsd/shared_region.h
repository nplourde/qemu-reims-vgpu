/*
 * The shared region (docs/research/FINDINGS.md, the entry for phase 2's
 * first rung): the address space dyld maps the dyld shared cache into, its
 * placeholder reserved at exec, and the two syscalls that read and fill it.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#ifndef DARWIN_USER_BSD_SHARED_REGION_H
#define DARWIN_USER_BSD_SHARED_REGION_H

#include <stdint.h>

/* Reserve the region's placeholder, vm_shared_region_enter's half that maps
 * something (osfmk/vm/vm_shared_region.c:2532). Returns 0, or -1 with
 * `*why` set. */
int darwin_shared_region_init(const char **why);

/* shared_region_check_np's body (bsd/vm/vm_unix.c:998). Returns the error
 * the syscall hands back - 0 with the start address written through `start`,
 * or an errno - and the caller turns that into x0 and CF. */
int darwin_shared_region_check(uint64_t *start);

/* One line under -loader-trace. */
void darwin_shared_region_trace(void);

/* Return zero for a validated request, negative Darwin errno otherwise.
 * This step does not install mappings or mark the region configured. */
int darwin_region_request(uint32_t nf, uint64_t files, uint32_t nm,
                          uint64_t maps);

#endif

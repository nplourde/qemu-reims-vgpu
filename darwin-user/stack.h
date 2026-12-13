/*
 * The stack a Darwin process is entered with. See stack.c.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#ifndef DARWIN_USER_STACK_H
#define DARWIN_USER_STACK_H

#include "macho.h"

/* The string kern_exec.c names the executable by inside the apple block. */
void darwin_executable_key(const char *exec_path, char *buf, size_t len);

/*
 * Map the stack, lay down argv, envp, the executable path and the apple
 * strings the way exec_copyout_strings() does, and return the value of the
 * stack pointer the guest is entered with. exec_path is the path as the guest
 * named it, which is not necessarily the path the host opened.
 */
int darwin_stack_build(const DarwinImage *im, char *const *argv,
                       char *const *envp, const char *exec_path,
                       uint64_t *sp_out, int *applec_out, const char **why);

/* Walk the block the way dyld does -- header, argc, argv, envp, path, apple --
 * and compare every entry with the host vector it was built from. Says what
 * is wrong if it does not walk. */
int darwin_stack_check(uint64_t sp, uint64_t mh_addr, char *const *argv,
                       char *const *envp, const char *exec_path, int applec,
                       const char **why);

/* Report the block. Every address is read through g2h, so what is printed is
 * what the guest would read. */
void darwin_stack_trace(uint64_t sp, int has_dylinker, const char *exec_path);

#endif /* DARWIN_USER_STACK_H */

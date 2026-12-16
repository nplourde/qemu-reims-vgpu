# The aarch64-darwin-user target: user-mode emulation of a Darwin (macOS)
# guest on a Linux host.  See docs/research/DARWIN-USER.md in the mBoot tree
# for what this is for and how far it has got.
#
# SPDX-License-Identifier: GPL-2.0-or-later

if not have_darwin_user
  subdir_done()
endif

darwin_user_ss = ss.source_set()

# common-user/safe-syscall.S and the shared error path include special-errno.h
# by name, and each user-mode flavour supplies its own values.
common_user_inc += include_directories('include')

# macho.c is the Mach-O loader: the slice, the load commands, the segments, the
# slide, the entry point; stack.c writes the argument block XNU enters a
# process with; commpage.c writes the page that process reads instead of
# trapping.  aarch64/cpu_loop.c and bsd/syscall.c take the trap that process
# executes: the class decode is XNU's, the table is the census, and the rows
# it does not have yet name the call they refuse.  mach/traps.c is the part
# of the Mach class that needs no server: the traps whose whole answer is a
# port name.
darwin_user_ss.add(files(
  'main.c',
  'macho.c',
  'mmap.c',
  'stack.c',
  'commpage.c',
  'signal.c',
  'bsd/syscall.c',
  'bsd/file.c',
  'bsd/cache-signature.c',
  'bsd/shared_region.c',
  'mach/traps.c',
))

# The target is aarch64-only for its whole life (see Phase 1a in
# docs/research/DARWIN-USER.md), so the target directory is not gated on a
# CONFIG symbol the way linux-user's per-arch lists are.
darwin_user_ss.add(files(
  'aarch64/cpu_loop.c',
))

specific_ss.add_all(when: 'CONFIG_DARWIN_USER', if_true: darwin_user_ss)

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
# trapping.  The svc #0x80 dispatch is the next file; until it exists this
# target maps a program and then says what it still cannot do.
darwin_user_ss.add(files(
  'main.c',
  'macho.c',
  'mmap.c',
  'stack.c',
  'commpage.c',
  'signal.c',
))

specific_ss.add_all(when: 'CONFIG_DARWIN_USER', if_true: darwin_user_ss)

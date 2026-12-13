/*
 * Darwin errno values, as the guest names them.
 *
 * Generated from XNU's bsd/sys/errno.h (xnu-12377.1.9) by
 *   grep -E '^#define[ \t]+E[A-Z0-9]+[ \t]+[0-9]+' bsd/sys/errno.h
 * with the values kept in XNU's order and the duplicate names dropped
 * (EWOULDBLOCK is EAGAIN, and the two are one value on both hosts).
 *
 * Do not "fix" a value by comparing it with the host's: that is the whole
 * point of this file. Linux and Darwin agree on 1..34 except that EAGAIN and
 * EDEADLK are swapped, and above 34 they are unrelated.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#ifndef DARWIN_ERRNO_DEFS_H
#define DARWIN_ERRNO_DEFS_H

#define TARGET_EPERM          1    /* Operation not permitted */
#define TARGET_ENOENT         2    /* No such file or directory */
#define TARGET_ESRCH          3    /* No such process */
#define TARGET_EINTR          4    /* Interrupted system call */
#define TARGET_EIO            5    /* Input/output error */
#define TARGET_ENXIO          6    /* Device not configured */
#define TARGET_E2BIG          7    /* Argument list too long */
#define TARGET_ENOEXEC        8    /* Exec format error */
#define TARGET_EBADF          9    /* Bad file descriptor */
#define TARGET_ECHILD         10   /* No child processes */
#define TARGET_EDEADLK        11   /* Resource deadlock avoided */
#define TARGET_ENOMEM         12   /* Cannot allocate memory */
#define TARGET_EACCES         13   /* Permission denied */
#define TARGET_EFAULT         14   /* Bad address */
#define TARGET_ENOTBLK        15   /* Block device required */
#define TARGET_EBUSY          16   /* Device / Resource busy */
#define TARGET_EEXIST         17   /* File exists */
#define TARGET_EXDEV          18   /* Cross-device link */
#define TARGET_ENODEV         19   /* Operation not supported by device */
#define TARGET_ENOTDIR        20   /* Not a directory */
#define TARGET_EISDIR         21   /* Is a directory */
#define TARGET_EINVAL         22   /* Invalid argument */
#define TARGET_ENFILE         23   /* Too many open files in system */
#define TARGET_EMFILE         24   /* Too many open files */
#define TARGET_ENOTTY         25   /* Inappropriate ioctl for device */
#define TARGET_ETXTBSY        26   /* Text file busy */
#define TARGET_EFBIG          27   /* File too large */
#define TARGET_ENOSPC         28   /* No space left on device */
#define TARGET_ESPIPE         29   /* Illegal seek */
#define TARGET_EROFS          30   /* Read-only file system */
#define TARGET_EMLINK         31   /* Too many links */
#define TARGET_EPIPE          32   /* Broken pipe */
#define TARGET_EDOM           33   /* Numerical argument out of domain */
#define TARGET_ERANGE         34   /* Result too large */
#define TARGET_EAGAIN         35   /* Resource temporarily unavailable */
#define TARGET_EINPROGRESS    36   /* Operation now in progress */
#define TARGET_EALREADY       37   /* Operation already in progress */
#define TARGET_ENOTSOCK       38   /* Socket operation on non-socket */
#define TARGET_EDESTADDRREQ   39   /* Destination address required */
#define TARGET_EMSGSIZE       40   /* Message too long */
#define TARGET_EPROTOTYPE     41   /* Protocol wrong type for socket */
#define TARGET_ENOPROTOOPT    42   /* Protocol not available */
#define TARGET_EPROTONOSUPPORT 43   /* Protocol not supported */
#define TARGET_ESOCKTNOSUPPORT 44   /* Socket type not supported */
#define TARGET_ENOTSUP        45   /* Operation not supported */
#define TARGET_EPFNOSUPPORT   46   /* Protocol family not supported */
#define TARGET_EAFNOSUPPORT   47   /* Address family not supported by protocol family */
#define TARGET_EADDRINUSE     48   /* Address already in use */
#define TARGET_EADDRNOTAVAIL  49   /* Can't assign requested address */
#define TARGET_ENETDOWN       50   /* Network is down */
#define TARGET_ENETUNREACH    51   /* Network is unreachable */
#define TARGET_ENETRESET      52   /* Network dropped connection on reset */
#define TARGET_ECONNABORTED   53   /* Software caused connection abort */
#define TARGET_ECONNRESET     54   /* Connection reset by peer */
#define TARGET_ENOBUFS        55   /* No buffer space available */
#define TARGET_EISCONN        56   /* Socket is already connected */
#define TARGET_ENOTCONN       57   /* Socket is not connected */
#define TARGET_ESHUTDOWN      58   /* Can't send after socket shutdown */
#define TARGET_ETOOMANYREFS   59   /* Too many references: can't splice */
#define TARGET_ETIMEDOUT      60   /* Operation timed out */
#define TARGET_ECONNREFUSED   61   /* Connection refused */
#define TARGET_ELOOP          62   /* Too many levels of symbolic links */
#define TARGET_ENAMETOOLONG   63   /* File name too long */
#define TARGET_EHOSTDOWN      64   /* Host is down */
#define TARGET_EHOSTUNREACH   65   /* No route to host */
#define TARGET_ENOTEMPTY      66   /* Directory not empty */
#define TARGET_EPROCLIM       67   /* Too many processes */
#define TARGET_EUSERS         68   /* Too many users */
#define TARGET_EDQUOT         69   /* Disc quota exceeded */
#define TARGET_ESTALE         70   /* Stale NFS file handle */
#define TARGET_EREMOTE        71   /* Too many levels of remote in path */
#define TARGET_EBADRPC        72   /* RPC struct is bad */
#define TARGET_ERPCMISMATCH   73   /* RPC version wrong */
#define TARGET_EPROGUNAVAIL   74   /* RPC prog. not avail */
#define TARGET_EPROGMISMATCH  75   /* Program version wrong */
#define TARGET_EPROCUNAVAIL   76   /* Bad procedure for program */
#define TARGET_ENOLCK         77   /* No locks available */
#define TARGET_ENOSYS         78   /* Function not implemented */
#define TARGET_EFTYPE         79   /* Inappropriate file type or format */
#define TARGET_EAUTH          80   /* Authentication error */
#define TARGET_ENEEDAUTH      81   /* Need authenticator */
#define TARGET_EPWROFF        82   /* Device power is off */
#define TARGET_EDEVERR        83   /* Device error, e.g. paper out */
#define TARGET_EOVERFLOW      84   /* Value too large to be stored in data type */
#define TARGET_EBADEXEC       85   /* Bad executable */
#define TARGET_EBADARCH       86   /* Bad CPU type in executable */
#define TARGET_ESHLIBVERS     87   /* Shared library version mismatch */
#define TARGET_EBADMACHO      88   /* Malformed Macho file */
#define TARGET_ECANCELED      89   /* Operation canceled */
#define TARGET_EIDRM          90   /* Identifier removed */
#define TARGET_ENOMSG         91   /* No message of desired type */
#define TARGET_EILSEQ         92   /* Illegal byte sequence */
#define TARGET_ENOATTR        93   /* Attribute not found */
#define TARGET_EBADMSG        94   /* Bad message */
#define TARGET_EMULTIHOP      95   /* Reserved */
#define TARGET_ENODATA        96   /* No message available on STREAM */
#define TARGET_ENOLINK        97   /* Reserved */
#define TARGET_ENOSR          98   /* No STREAM resources */
#define TARGET_ENOSTR         99   /* Not a STREAM */
#define TARGET_EPROTO         100  /* Protocol error */
#define TARGET_ETIME          101  /* STREAM ioctl timeout */
#define TARGET_EOPNOTSUPP     102  /* Operation not supported on socket */
#define TARGET_ENOPOLICY      103  /* No such policy registered */
#define TARGET_ENOTRECOVERABLE 104  /* State not recoverable */
#define TARGET_EOWNERDEAD     105  /* Previous owner died */
#define TARGET_EQFULL         106  /* Interface output queue is full */
#define TARGET_ENOTCAPABLE    107  /* Capabilities insufficient */
#define TARGET_ELAST          107  /* Must be equal largest errno */
#define TARGET_ECVCERORR      256
#define TARGET_ECVPERORR      512

#endif /* DARWIN_ERRNO_DEFS_H */

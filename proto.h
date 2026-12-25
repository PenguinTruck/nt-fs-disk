/* SPDX-License-Identifier: GPL-2.0-or-later */
/* nt-fs-host wire protocol: the guest connects to the host; each connection carries one request at a time.
 * Little endian, packed. Paths are WTF-8, relative to the exported root, separated by '/'. */
#ifndef BFS_PROTO_H
#define BFS_PROTO_H
#include <stdint.h>
#define BFS_MAGIC 0x53464224u
#define BFS_VERSION 2
#define BFS_PORT 5560
#define BFS_IO (1u<<20)               /* largest read or write */
#define BFS_MSG (BFS_IO+(128u<<10))   /* largest message body */
enum { OP_GETATTR=1, OP_FGETATTR, OP_READDIR, OP_OPEN, OP_CLOSE, OP_READ, OP_WRITE, OP_APPEND, OP_TRUNC, OP_FTRUNC, OP_FSYNC,
       OP_MKDIR, OP_UNLINK, OP_RMDIR, OP_RENAME, OP_UTIMENS, OP_READONLY, OP_STATFS, OP_READLINK, OP_SYMLINK, OP_LINK, OP_RESERVE,
       /* nt-fs-agent only. FREEZE: stop the user's programs, write everything to disk, list the files in use ("flags TAB program TAB path" lines:
        * w = cannot be written, d = cannot be deleted or renamed, r = cannot be read), then say goodbye. THAW: let the programs go on. SYNC: write everything to disk.
        * STATS: who wrote how much (nt_fs_stats.c); a = number of the last batch that was stored, flags 1 = up to now */
       OP_FREEZE, OP_THAW, OP_SYNC, OP_STATS };
#pragma pack(push,1)
typedef struct { uint32_t magic, version; uint64_t instance; char token[64]; } BfsHello;                       /* guest -> host */
typedef struct { uint32_t magic, version; uint64_t session; } BfsWelcome;                                       /* host -> guest */
typedef struct { uint32_t len, op; uint64_t h, a, b; uint32_t flags, n1; } BfsReq;                              /* body: len bytes; first n1 are path 1 */
typedef struct { uint32_t len, err; uint64_t a; } BfsRep;                                                       /* err: Win32 error, 0 = ok; OPEN also returns the 8-byte file number */
typedef struct { uint64_t ino, size, alloc; int64_t atime, mtime, ctime, btime; uint32_t attr, nlink, tag, pad; } BfsAttr;  /* FILETIME units */
typedef struct { BfsAttr st; uint32_t nlen; } BfsDirent;                                                        /* followed by the name */
#pragma pack(pop)
/* err of a reply without a request, or instead of carrying one out: this side is leaving, everything it did is saved, the request was not done */
#define BFS_LEAVING 0xFFFFFFFEu
/* hello with this version: only asks whether the host still has connections of this instance (welcome.session 1 or 0). A VM brought back from a saved state does not notice that its connections are gone */
#define BFS_ASK (BFS_VERSION|0x10000)
enum { BO_READ=1, BO_WRITE=2, BO_CREATE=4, BO_EXCL=8, BO_TRUNC=16, BO_READONLY=32 };
#endif

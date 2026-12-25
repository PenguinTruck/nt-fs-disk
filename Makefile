# needs libntfs-3g headers (Debian/Ubuntu: ntfs-3g-dev); at run time: qemu-storage-daemon with fuse exports, qemu-img, fusermount3
CFLAGS ?= -O2 -g -Wall -Wno-misleading-indentation
NTFS_CFLAGS ?= $(shell pkg-config --cflags libntfs-3g)
NTFS_LIBS ?= $(shell pkg-config --libs libntfs-3g)
nt-fs-disk: nt_fs_disk.c wof.c proto.h
	$(CC) $(CFLAGS) $(NTFS_CFLAGS) -o $@ nt_fs_disk.c wof.c $(NTFS_LIBS) -lpthread
clean:
	rm -f nt-fs-disk
.PHONY: clean

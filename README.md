# nt-fs-disk

Reads and writes the files on a powered-off Windows disk image (`.qcow2`, NTFS) without root and without starting Windows.

It is the offline half of a pair. While Windows runs, `nt-fs-agent` inside Windows serves its files; while Windows is off, `nt-fs-disk` does.
Both speak the same protocol ([`proto.h`](proto.h)) to `nt-fs-host`, which shows the files as an ordinary Linux folder.
`nt-fs-disk` does nothing visible on its own: it needs a program on the other end of the socket.

## Build and run

Needs `libntfs-3g` with headers (Debian/Ubuntu: `ntfs-3g-dev`), and at run time `qemu-storage-daemon` with FUSE export support, `qemu-img` and `fusermount3`.

```
make
./nt-fs-disk -u /path/to/nt-fs-host.sock -k tokenfile windows.qcow2
./nt-fs-disk --recover windows.qcow2
```

| Option | Meaning |
|---|---|
| `-u socket` / `-t host:port` | where `nt-fs-host` listens |
| `-k file` | shared token |
| `-i seconds` | leave after being idle this long, unless files are open |
| `-c` | check first: leave with code 4 instead of serving a disk that was not cleanly shut down |
| `--scratch layer.qcow2` | serve through a throw-away layer: everything can be changed, the image is never written, not even when it belongs to a suspended VM. For showing the files of a sleeping Windows |
| `--written file` | on leaving, store there how many bytes were really written to the image and its log |
| `--recover` | finish or drop an interrupted change, then exit |

Stop it with `SIGTERM`; it saves everything first, then tells `nt-fs-host` that it is leaving, so requests that arrive meanwhile can safely be repeated elsewhere.

Exit codes: 0 fine, 1 failed, 2 wrong arguments, 3 image in use (usually: Windows is running), 4 not cleanly shut down (`-c`).

**After a crash, run `--recover` (or start `nt-fs-disk` again) before booting Windows.** A leftover `<image>.nt-fs-disk-log` file means this is still needed.

## How it protects the disk

- **Never both at once.** QEMU's image lock keeps a VM and `nt-fs-disk` from opening the same image.
- **Only cleanly shut down disks are written.** Hibernated, fast-startup, crashed or check-pending volumes are read only.
- **Crashes are undone or finished.** Changes to existing blocks wait in memory, are stored in a log next to the image, and only then applied. New data goes straight to free space, so it is written once. Changes are saved after one idle second, after at most about five busy seconds, and on `fsync`.
- `C:\Windows` is read only.

Rewriting existing bytes inside a file goes directly to the disk, as on most file systems: after a crash such a file can hold a mix of old and new bytes.

## Files with special contents

| Kind | Behaviour |
|---|---|
| NTFS compression, `compact /exe` (XPRESS, LZX) | readable; stored uncompressed when first written |
| EFS encrypted, cloud placeholders | access denied, never served as zeros |
| Symbolic links, junctions | shown as links |

## Limits

- Tested with Windows 11 images. Real power loss has not been tested, only killed processes.
- Serves the largest NTFS partition; 512-byte sectors only.
- Paths of 65535 bytes, 65536 open files.

## License

GPL-2.0-or-later, see [LICENSE](LICENSE). It links with `libntfs-3g`.

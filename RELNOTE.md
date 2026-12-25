# Release note for CHFS-zpoline 0.2.0 (2026/12/25)

CHFS 3.2.0 or later is required.

## Updated features
- fork - the file position of a file in CHFS is shared by the parent and the child.  The child connects to the CHFS servers at the first access to CHFS, or just before it creates a thread
- vfork is executed as fork
- exec - file descriptors of regular files and directories in CHFS without FD_CLOEXEC, and the working directory in CHFS are inherited by the new program executed with CHFS-zpoline
- posix_spawn, also used by system(), pidfd_spawn and Python subprocess, is executed as fork with CLONE_VFORK when a file descriptor of CHFS is open or the working directory is passed by exec
- close reports the write-back error of the buffered data
- the child of fork by a thread other than the one that initialized CHFS cannot access CHFS, e.g., write fails by EIO
- up to 1048576 file descriptors of CHFS
- test/test.sh to test fork, exec and posix_spawn
- README - fork and exec, Open MPI, and limitations

## Bug fixes
- the parent crashes after vfork, e.g., by subprocess.run() of Python 3.12
- the child of fork by a thread other than the one that initialized CHFS exits by an error, even when it only calls exec
- race of open, close, dup and close_range by threads, which may access freed memory

# Release note for CHFS-zpoline 0.1.0 (2025/7/14)

CHFS-zpoline is a syscall interception library for [CHFS](https://github.com/otatebe/chfs.git) using [zpoline](https://github.com/yasukata/zpoline.git) to enable POSIX access.

## Technical details

Haruka Miyauchi, Sohei Koyama (advisor), Osamu Tatebe (advisor), "[Design of Reliable and Efficient Syscall Hooking Library for a Parallel File System](https://sc24.supercomputing.org/proceedings/poster/poster_pages/post287.html)", The International Conference for High Performance Computing, Networking, Storage, and Analysis (SC), ACM Student Research Competition Undergraduate, Atlanta GA, November 19-21, 2024

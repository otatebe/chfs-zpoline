# chfs-zpoline

Syscall interception library for [CHFS](https://github.com/otatebe/chfs) using [zpoline](https://github.com/yasukata/zpoline) to enable POSIX access.

## Dependency

- CHFS 3.2.0 or later
- binutils (zpoline uses libopcodes)

## How to build

   PKG_CONFIG_PATH must be set if CHFS is installed in a non-standard location.
   ```
   export PKG_CONFIG_PATH=$CHFS_PREFIX/lib/pkgconfig:$PKG_CONFIG_PATH
   ```

   ```
   autoreconf --install
   ./configure [ --prefix=PREFIX ]
   make
   make install
   ```

   Default PREFIX is /usr/local.

## Setup

```
sudo sysctl vm.mmap_min_addr=0
export LIBZPHOOK=$PREFIX/lib/libcz.so
export LIBZPDIRS="$PWD /data"
```

LIBZPDIRS specifies hooked directories.  If LIBZPDIRS is not specified, /chfs is considered to be a virtual mount directory.

## How to use

```
LD_PRELOAD=$PREFIX/lib/libzpoline.so program ...
```

## Test

```
sh test/test.sh [dir]
```

It tests fork, exec and `posix_spawn` with CHFS servers running and the environment variables set as above.  It requires bash, a C compiler, Python 3.9 or later, and glibc 2.34 or later.  dir is a new directory to be created in CHFS, default `cz-test-PID` in the first directory of LIBZPDIRS or /chfs, which is removed at the end.  Files flushed to the backend of CHFS remain there.  CZ_CGROUP specifies a writable directory of cgroup v2 to test `posix_spawnattr_setcgroup_np()`, which is skipped by default.  See test/test.sh for other options.  It takes a few minutes, since zpoline rewrites the code at each exec.  Run it both with and without LIBZPDIRS, since some tests depend on it, e.g., a relative path in a local directory with LIBZPDIRS, and the root directory of CHFS without LIBZPDIRS.

## Fork and exec

- The file position of a file in CHFS is shared by the parent and the child after fork, as other file systems.
- The child of fork connects to the CHFS servers at the first access to CHFS, or just before it creates a thread, so that it can close all file descriptors before exec, e.g., `prterun` of Open MPI.  When it closes them after an access to CHFS, the following access aborts, see [#9](https://github.com/otatebe/chfs-zpoline/issues/9).
- vfork is executed as fork, which is allowed by POSIX.1-2001.  The parent is not suspended until the child calls exec or exits, and changes of the memory by the child are not seen by the parent.
- File descriptors of regular files and directories in CHFS without `FD_CLOEXEC` are inherited by exec, e.g., `/bin/echo hello > file`, when the new program is also executed with CHFS-zpoline.  The working directory in CHFS is also inherited, e.g., `cd dir && /bin/ls`.  They are passed by a memfd and the environment variable `CHFS_EXEC_FD`.  A program without CHFS-zpoline fails to access the file descriptors by `EBADF`, inherits the memfds as file descriptors, and starts in the working directory of the kernel, which is not changed by `chdir` to a directory in CHFS.  The position of `getdents` of a directory is not inherited.
- A program starts in the working directory of the kernel.  A relative path is in CHFS when the working directory is in LIBZPDIRS, or always without LIBZPDIRS.  `getcwd` returns the working directory in CHFS after `chdir` to it.
- `posix_spawn` of glibc, which is also used by `system()`, `pidfd_spawn` and Python `subprocess` with `close_fds=False`, is executed as fork with `CLONE_VFORK` when a file descriptor of CHFS is open, or the working directory is passed by exec, so that they are inherited, and the file actions access CHFS.  The parent is suspended until the child calls exec or exits as before, but it takes time to copy the page table as fork, e.g., 25 ms for a process of 2 GiB.

### Limitations

- The child of fork, or of `posix_spawn` executed as fork, by a thread other than the one that initialized CHFS cannot access CHFS, e.g., by file actions with a path in CHFS.  The access fails, e.g., `write` fails by `EIO`.  It can call exec, which inherits file descriptors of CHFS.
- When `posix_spawn` is executed as fork, accesses to CHFS by other threads of the parent are blocked until the child calls exec or exits.  The child may deadlock when another thread of the parent holds a lock of the namespace of CHFS-zpoline, e.g., by malloc, as the child of fork.
- A program executed without CHFS-zpoline cannot change the working directory to a directory only in CHFS, e.g., the daemon of Open MPI on another node started by ssh, and the ranks there start in the home directory.  Without LIBZPDIRS, the path starting with /chfs cannot be used.  `cd dir && exec program` by a shell with CHFS-zpoline works instead.  ssh with CHFS-zpoline aborts, since it closes all file descriptors at start, see [#9](https://github.com/otatebe/chfs-zpoline/issues/9).  To run Open MPI on several nodes, set the MCA parameter `plm_ssh_agent` to `env -u LD_PRELOAD ssh`.
- Open MPI 5 sometimes fails in `MPI_Init` by `The gds/shmem2 component attempted to attach to a shared-memory segment at a particular base address, but was given a different one`, about 1 to 3 in 100 runs.  The bitmap of zpoline, 32 TiB placed at a random address, may occupy the address of a shared-memory segment of PMIx chosen by the PMIx server, see [#18](https://github.com/otatebe/chfs-zpoline/issues/18).  Set the environment variable `PMIX_MCA_gds` to `hash` to avoid it.
- When `posix_spawn` is not executed as fork, the child opens a file, e.g., by `posix_spawn_file_actions_addopen()`, and changes the working directory in the local file system, not in CHFS.
- After clone with `CLONE_VM` but without `CLONE_VFORK` and `CLONE_THREAD`, which is not used by glibc, the process ID is checked at every system call, and writes to file descriptors of CHFS by the child go to `/dev/null`.
- A file opened with `O_APPEND`, e.g., by `>>` of a shell, is appended from the end of the file at open, not at each write.  When several processes that open the file separately append to it at the same time, data may be overwritten.  Processes sharing the file position by fork or exec do not overwrite each other.  A write after `lseek` or `read` does not append, and `O_APPEND` set by `fcntl` is ignored.  It requires CHFS that supports `O_APPEND`.  Otherwise, the file is written from the start.
- `_exit`, exit, exec or fork in a signal handler interrupting access to CHFS of the same thread deadlocks.
- When a process is killed by a signal, the slot of the shared file position is not released.  When slots run out, the file position is not shared after fork.

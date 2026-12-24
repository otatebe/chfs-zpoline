#include <config.h>
#define _GNU_SOURCE
#include <string.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/mman.h>
#include <sys/ioctl.h>
#include <sched.h>
#include <stdint.h>
#include <unistd.h>
#include <stdlib.h>
#include <stdio.h>
#include <errno.h>
#include <dlfcn.h>
#include <signal.h>
#include <pthread.h>
#include <sys/wait.h>
#include <chfs.h>
#include <abt.h>

const char *syscall_string(int);

#ifdef DEBUG
#define _DEBUG(x)	x
#define _ASSERT(x)	do { if ((x) == 0) fprintf(stderr, \
		"%s:%d: %s: Assertion '%s' failed.\n", \
		__FILE__, __LINE__, __func__, #x), exit(1); } while (0);
#else
#define _DEBUG(x)
#define _ASSERT(x)
#endif

typedef long (*syscall_fn_t)(long, long, long, long, long, long, long);

static syscall_fn_t real_next_sys_call = NULL;

static long next_sys_call(long a1, long a2, long a3, long a4, long a5,
	long a6, long a7)
{
	long ret;
	int save_errno;

	ret = real_next_sys_call(a1, a2, a3, a4, a5, a6, a7);
	save_errno = errno;
	_DEBUG(printf("call[%d]: %s(%ld, %ld, %ld, %ld, %ld, %ld) = %ld %s\n",
		getpid(), syscall_string(a1), a2, a3, a4, a5, a6, a7, ret,
		ret < 0 ? strerror(-ret) : ""));
	_DEBUG(fflush(stdout));
	_ASSERT(strcmp(syscall_string(a1), "unknown"));
	errno = save_errno;
	return (ret);
}

/*
 * A relative path is in CHFS when is_cwd_chfs is set.  At first, it is set
 * when the working directory of the kernel is in LIBZPDIRS, or always
 * without LIBZPDIRS, see cwd_init().  cwd_changed is set by chdir to a
 * directory in CHFS, which is not known by the kernel.
 */
static int is_cwd_chfs = 1;
static int cwd_changed = 0;

#define CHFS_DIR	"/chfs"
#define CHFS_LEN	5
#define SKIP_DIR(p)	(p += CHFS_LEN)
#ifdef DEBUG
#define IS_CHFS_DFT(p)	(printf("path[%d] = %s\n", getpid(), p), \
				((strncmp(p, CHFS_DIR, CHFS_LEN) == 0 && \
				(p[CHFS_LEN] == '\0' || p[CHFS_LEN] == '/') && \
				SKIP_DIR(p)) || (is_cwd_chfs && p[0] != '/')))
#else
#define IS_CHFS_DFT(p)	((strncmp(p, CHFS_DIR, CHFS_LEN) == 0 && \
				(p[CHFS_LEN] == '\0' || p[CHFS_LEN] == '/') && \
				SKIP_DIR(p)) || (is_cwd_chfs && p[0] != '/'))
#endif

#define MAX_HOOK_DIR_LEN	10
static char *hook_dir[MAX_HOOK_DIR_LEN] = { NULL };
static int hook_dir_len = 0;

char *canonical_path(const char *);

static void
hook_init()
{
	char *dirs = getenv("LIBZPDIRS"), *d;
	int i = 0;

	if (dirs == NULL)
		return;
	d = strtok(dirs, " ");
	if (d == NULL)
		return;
	do
		hook_dir[i++] = canonical_path(d);
	while (i < MAX_HOOK_DIR_LEN && (d = strtok(NULL, " ")));
	hook_dir_len = i;
#ifdef DEBUG
	for (i = 0; i < hook_dir_len; ++i)
		printf("hook dir[%d] = %s\n", i, hook_dir[i]);
#endif
}

static int is_chfs_path(char *);

/* called after chfs_init(), which sets the working directory of libchfs */
static void
cwd_init(void)
{
	char *cwd;

	if (hook_dir_len == 0)
		return;
	cwd = get_current_dir_name();
	if (cwd == NULL)
		return;
	is_cwd_chfs = is_chfs_path(cwd);
	free(cwd);
}

/*
 * whether the working directory is passed to the new program by exec, which
 * starts with the working directory of the kernel, see cwd_init()
 */
static int
cwd_export_needed(void)
{
	return (is_cwd_chfs ? cwd_changed : hook_dir_len == 0);
}

#include <ctype.h>

static int
is_shared_library(char *p)
{
	int s = strlen(p) - 1;

	while (s > 0 && isdigit(p[s])) {
		while (s > 0 && isdigit(p[s])) {
			--s;
		}
		if (s > 0 && p[s] == '.')
			--s;
		else
			return (0);
	}
	if (s > 3 && p[s] == 'o' && p[s - 1] == 's' && p[s - 2] == '.')
		return (1);
	return (0);
}

static int
is_chfs_path(char *path)
{
	int i;

	if (path == NULL)
		return (0);
	_DEBUG(printf("path[%d] = %s\n", getpid(), path));
	if (path[0] != '/')
		return (is_cwd_chfs);
	for (i = 0; i < hook_dir_len; ++i) {
		int len = strlen(hook_dir[i]);

		if (strncmp(&path[1], hook_dir[i], len) == 0 &&
			(path[len + 1] == '\0' || path[len + 1] == '/') &&
			(!is_shared_library(path)))
			return (1);
	}
	return (0);
}

#define IS_CHFS(p)	(hook_dir_len == 0 ? IS_CHFS_DFT(p) : is_chfs_path(p))

/*
 * A file descriptor of CHFS is emulated by a file descriptor of /dev/null
 * with FD_CLOEXEC.  FD_ENT(fd)->fd is the file descriptor of libchfs, and
 * FD_ENT(fd)->cloexec is FD_CLOEXEC set by the application.  FD_ENT(fd)->ref
 * is the reference count of the file descriptor fd of libchfs.
 *
 * The entries are allocated by blocks, which are never freed nor moved, so
 * that other threads read them without a lock.  The fields are accessed by
 * atomic operations.  The blocks of the file descriptors less than fd_num
 * are allocated.
 */
struct fd_ent {
	int fd;	/* duplicated chfs fd */
	int ref;
	int cloexec;
};

#define FD_BLOCK_SHIFT	10
#define FD_BLOCK_SIZE	(1 << FD_BLOCK_SHIFT)
/*
 * 1048576 file descriptors, the default of /proc/sys/fs/nr_open.  A file
 * of CHFS is not opened by a larger number, which fails by ENOMEM.
 */
#define FD_BLOCK_NUM	1024

static struct fd_ent *fd_block[FD_BLOCK_NUM];
static int fd_num = 0;

#define FD_ENT(fd)	(&fd_block[(fd) >> FD_BLOCK_SHIFT][(fd) & \
				(FD_BLOCK_SIZE - 1)])

/* the number of file descriptors to be checked */
static int
fd_list_num(void)
{
	return (__atomic_load_n(&fd_num, __ATOMIC_ACQUIRE));
}

/* the entry of fd, or NULL when it is not allocated */
static struct fd_ent *
fd_ent(int fd)
{
	return (fd >= 0 && fd < fd_list_num() ? FD_ENT(fd) : NULL);
}

/* the file descriptor of libchfs mapped from fd, or -1 */
static int
fd_get(int fd)
{
	struct fd_ent *e = fd_ent(fd);

	return (e == NULL ? -1 : __atomic_load_n(&e->fd, __ATOMIC_ACQUIRE));
}

static int
fd_get_cloexec(int fd)
{
	struct fd_ent *e = fd_ent(fd);

	return (e != NULL && __atomic_load_n(&e->cloexec, __ATOMIC_RELAXED));
}

static void
fd_set_cloexec(int fd, int cloexec)
{
	struct fd_ent *e = fd_ent(fd);

	if (e != NULL)
		__atomic_store_n(&e->cloexec, cloexec, __ATOMIC_RELAXED);
}

/* allocates the entries of the file descriptors less than num */
static int
alloc_fd_list(int num)
{
	struct fd_ent *b, *null;
	int i, j, n;

	if (num > FD_BLOCK_NUM * FD_BLOCK_SIZE)
		return (-1);
	n = (num + FD_BLOCK_SIZE - 1) >> FD_BLOCK_SHIFT;
	for (i = 0; i < n; ++i) {
		if (__atomic_load_n(&fd_block[i], __ATOMIC_ACQUIRE) != NULL)
			continue;
		b = malloc(FD_BLOCK_SIZE * sizeof(*b));
		if (b == NULL)
			return (-1);
		for (j = 0; j < FD_BLOCK_SIZE; ++j) {
			b[j].fd = -1;
			b[j].ref = 0;
			b[j].cloexec = 0;
		}
		null = NULL;
		/* another thread may allocate it */
		if (!__atomic_compare_exchange_n(&fd_block[i], &null, b, 0,
			__ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
			free(b);
	}
	n <<= FD_BLOCK_SHIFT;
	i = fd_list_num();
	while (i < n && !__atomic_compare_exchange_n(&fd_num, &i, n, 0,
		__ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
		;
	return (0);
}

static int
alloc_fd(int newfd)
{
	int fd = open("/dev/null", O_RDWR|O_CLOEXEC);

	if (fd == -1 || fd == newfd)
		return (fd);
	newfd = dup3(fd, newfd, O_CLOEXEC);
	close(fd);
	return (newfd);
}

static int
alloc_fd_min(int min)
{
	int fd = open("/dev/null", O_RDWR|O_CLOEXEC), newfd;

	if (fd == -1 || fd >= min)
		return (fd);
	newfd = fcntl(fd, F_DUPFD_CLOEXEC, min);
	close(fd);
	return (newfd);
}

/*
 * decrements the reference count of a file descriptor of libchfs, and
 * closes it when it is not referred to.  It returns -1 with errno when the
 * write-back fails at close.
 */
static int
unref_fd(int fd2)
{
	int ref = __atomic_sub_fetch(&FD_ENT(fd2)->ref, 1, __ATOMIC_ACQ_REL);

	_ASSERT(ref >= 0);
	if (ref == 0)
		return (chfs_close(fd2));
	return (0);
}

/*
 * removes the mapping of fd to a file descriptor of libchfs.  It returns -1
 * with errno when the write-back fails at close.
 */
static int
unmap_fd(int fd)
{
	struct fd_ent *e = fd_ent(fd);
	int fd2;

	if (e == NULL || __atomic_load_n(&e->fd, __ATOMIC_ACQUIRE) == -1)
		return (0);
	/* fd may be closed by other threads */
	fd2 = __atomic_exchange_n(&e->fd, -1, __ATOMIC_ACQ_REL);
	if (fd2 == -1)
		return (0);
	__atomic_store_n(&e->cloexec, 0, __ATOMIC_RELAXED);
	return (unref_fd(fd2));
}

static int
dup_internal(int oldfd, int newfd, int cloexec)
{
	struct fd_ent *e = FD_ENT(newfd);
	int fd2;

	__atomic_add_fetch(&FD_ENT(oldfd)->ref, 1, __ATOMIC_ACQ_REL);
	__atomic_store_n(&e->cloexec, cloexec, __ATOMIC_RELAXED);
	/*
	 * visible to other threads after the above.  If newfd is opened,
	 * close newfd, which may be replaced by other threads meanwhile.
	 */
	fd2 = __atomic_exchange_n(&e->fd, oldfd, __ATOMIC_ACQ_REL);
	if (fd2 != -1)
		unref_fd(fd2);
	_DEBUG(printf("dup(%d, %d)\n", oldfd, newfd));
	_DEBUG(fflush(stdout));
	return (newfd);
}

static int
dup_fd(int oldfd, int min, int cloexec)
{
	int newfd, max;

	if (oldfd < 0) {
		errno = EBADF;
		return (-1);
	}
	newfd = alloc_fd_min(min);
	if (newfd == -1)
		return (newfd);

	max = newfd > oldfd ? newfd : oldfd;
	if (alloc_fd_list(max + 1) < 0) {
		close(newfd);
		errno = ENOMEM;
		return (-1);
	}
	return (dup_internal(oldfd, newfd, cloexec));
}

/* maps a new file descriptor to fd of libchfs, which is closed on error */
static int
map_new_fd(int fd, int cloexec)
{
	int newfd = dup_fd(fd, 0, cloexec), err;

	if (newfd == -1) {
		err = errno;
		chfs_close(fd);
		errno = err;
	}
	return (newfd);
}

static int
dup2_fd(int oldfd, int newfd, int cloexec)
{
	int max = newfd > oldfd ? newfd : oldfd;

	if (newfd < 0 || oldfd < 0) {
		errno = EBADF;
		return (-1);
	}
	if (alloc_fd_list(max + 1) < 0) {
		errno = ENOMEM;
		return (-1);
	}
	if (alloc_fd(newfd) == -1)
		return (-1);

	return (dup_internal(oldfd, newfd, cloexec));
}

static int
is_chfs_fd(int *fd)
{
	int fd2 = fd_get(*fd);

	if (fd2 == -1)
		return (0);
	*fd = fd2;
	return (1);
}

static int
hook_ret(int ret, long a1)
{
	if (ret == -1 && errno > 0)
		ret = -errno;
	_DEBUG(printf("chfs[%d]: %s = %d %s\n", getpid(), syscall_string(a1),
		ret, ret < 0 ? strerror(-ret) : ""));
	_DEBUG(fflush(stdout));
	return (ret);
}

/* memfd of the shared file positions to be passed by exec */
static int shared_fd = -1;

static long
hook_dup(long a1, long a2, long a3, long a4, long a5, long a6, long a7)
{
	int oldfd = a2;

	if (is_chfs_fd(&oldfd))
		return (hook_ret(dup_fd(oldfd, 0, 0), a1));
	return (next_sys_call(a1, a2, a3, a4, a5, a6, a7));
}

/* dup2 and dup3 */
static long
hook_dup2(long a1, long a2, long a3, long a4, long a5, long a6, long a7)
{
	int oldfd = a2;
	int newfd = a3;
	int cloexec = a1 == SYS_dup3 && (a4 & O_CLOEXEC);
	long ret;

	if (is_chfs_fd(&oldfd)) {
		if (a2 == a3) {
			if (a1 == SYS_dup3)
				return (-EINVAL);
			return (newfd);
		}
		return (hook_ret(dup2_fd(oldfd, newfd, cloexec), a1));
	}
	ret = next_sys_call(a1, a2, a3, a4, a5, a6, a7);
	/* newfd of CHFS is closed */
	if (ret >= 0)
		unmap_fd(newfd);
	return (ret);
}

/* FD_CLOEXEC by ioctl.  Other requests are sent to /dev/null as before */
static long
hook_ioctl(long a1, long a2, long a3, long a4, long a5, long a6, long a7)
{
	int fd = (int)a2;

	if (is_chfs_fd(&fd) && (a3 == FIOCLEX || a3 == FIONCLEX)) {
		fd_set_cloexec(a2, a3 == FIOCLEX);
		return (0);
	}
	return (next_sys_call(a1, a2, a3, a4, a5, a6, a7));
}

#ifdef SYS_close_range
#ifndef CLOSE_RANGE_UNSHARE
#define CLOSE_RANGE_UNSHARE	(1U << 1)
#endif
#ifndef CLOSE_RANGE_CLOEXEC
#define CLOSE_RANGE_CLOEXEC	(1U << 2)
#endif

/*
 * The memfd of the shared file positions is kept open not to be closed by
 * an application closing all file descriptors before exec, such as
 * subprocess of Python, since it is passed to a new program by exec.
 */
static long
hook_close_range(long a1, long a2, long a3, long a4, long a5, long a6,
	long a7)
{
	unsigned int first = a2, last = a3, flags = a4, fd, num;
	int tfd = shared_fd >= 0 ? chfs_exec_shared_fd() : -1;
	long ret;

	/* invalid arguments */
	if (first > last ||
		(flags & ~(CLOSE_RANGE_UNSHARE | CLOSE_RANGE_CLOEXEC)))
		return (next_sys_call(a1, a2, a3, a4, a5, a6, a7));
	/*
	 * removes the mappings before closing, since the numbers may be
	 * reused by other threads after closing, see hook_close()
	 */
	num = fd_list_num();
	for (fd = first; fd <= last && fd < num; ++fd) {
		if (fd_get(fd) == -1)
			continue;
		if (flags & CLOSE_RANGE_CLOEXEC)
			fd_set_cloexec(fd, 1);
		else
			unmap_fd(fd);
	}
	if (tfd >= 0 && (unsigned int)tfd >= first &&
		(unsigned int)tfd <= last && !(flags & CLOSE_RANGE_CLOEXEC)) {
		ret = 0;
		if ((unsigned int)tfd > first)
			ret = next_sys_call(a1, first, tfd - 1, a4, a5, a6,
				a7);
		if (ret == 0 && (unsigned int)tfd < last)
			ret = next_sys_call(a1, tfd + 1, last, a4, a5, a6,
				a7);
	} else
		ret = next_sys_call(a1, a2, a3, a4, a5, a6, a7);
	return (ret);
}
#endif

static long
hook_fcntl(long a1, long a2, long a3, long a4, long a5, long a6, long a7)
{
	int fd = a2;
	int op = a3;
	int arg = a4;

	if (is_chfs_fd(&fd)) {
		switch (op) {
		case F_DUPFD:
			return (hook_ret(dup_fd(fd, arg, 0), a1));
		case F_DUPFD_CLOEXEC:
			return (hook_ret(dup_fd(fd, arg, 1), a1));
		case F_GETFD:
			return (fd_get_cloexec(a2) ? FD_CLOEXEC : 0);
		case F_SETFD:
			fd_set_cloexec(a2, (arg & FD_CLOEXEC) != 0);
			return (0);
		}
		return (0);
	}
	return (next_sys_call(a1, a2, a3, a4, a5, a6, a7));
}

static int
hook_open_internal(const char *path, int flags, mode_t mode, long a1)
{
	int ret;

	if (flags & O_CREAT)
		ret = chfs_create(path, flags, mode);
	else
		ret = chfs_open(path, flags);
	if (ret < 0)
		return (hook_ret(ret, a1));
	return (hook_ret(map_new_fd(ret, (flags & O_CLOEXEC) != 0), a1));
}

static long
hook_open(long a1, long a2, long a3, long a4, long a5, long a6, long a7)
{
	char *path = (char *)a2;
	int flags = (int)a3;
	mode_t mode = (mode_t)a4;

	if (IS_CHFS(path)) {
		return (hook_open_internal(path, flags, mode, a1));
	}
	return (next_sys_call(a1, a2, a3, a4, a5, a6, a7));
}

static long
hook_close(long a1, long a2, long a3, long a4, long a5, long a6, long a7)
{
	int fd = (int)a2, fd2, r, save_errno;

	fd2 = fd;
	if (is_chfs_fd(&fd2)) {
		/*
		 * removes the mapping before closing, since the number may be
		 * reused by other threads after closing.  The error of the
		 * write-back is reported, but the file descriptor is closed.
		 */
		r = unmap_fd(fd);
		save_errno = errno;
		if (close(fd) == -1)
			perror("close");
		errno = save_errno;
		return (hook_ret(r, a1));
	}
	/* see hook_close_range() */
	if (fd >= 0 && fd == shared_fd && fd == chfs_exec_shared_fd())
		return (0);
	return (next_sys_call(a1, a2, a3, a4, a5, a6, a7));
}

static long
hook_read(long a1, long a2, long a3, long a4, long a5, long a6, long a7)
{
	int fd = (int)a2;
	void *buf = (void *)a3;
	size_t count = (size_t)a4;

	if (is_chfs_fd(&fd))
		return (hook_ret(chfs_read(fd, buf, count), a1));
	return (next_sys_call(a1, a2, a3, a4, a5, a6, a7));
}

static long
hook_write(long a1, long a2, long a3, long a4, long a5, long a6, long a7)
{
	int fd = (int)a2;
	void *buf = (void *)a3;
	size_t count = (size_t)a4;

	if (is_chfs_fd(&fd))
		return (hook_ret(chfs_write(fd, buf, count), a1));
	return (next_sys_call(a1, a2, a3, a4, a5, a6, a7));
}

static long
hook_stat(long a1, long a2, long a3, long a4, long a5, long a6, long a7)
{
	char *path = (char *)a2;
	struct stat *st = (struct stat *)a3;

	if (IS_CHFS(path)) {
		return (hook_ret(chfs_stat(path, st), a1));
	}
	return (next_sys_call(a1, a2, a3, a4, a5, a6, a7));
}

static long
hook_pread64(long a1, long a2, long a3, long a4, long a5, long a6, long a7)
{
	int fd = (int)a2;
	void *buf = (void *)a3;
	size_t count = (size_t)a4;
	off_t offset = (off_t)a5;

	if (is_chfs_fd(&fd))
		return (hook_ret(chfs_pread(fd, buf, count, offset), a1));
	return (next_sys_call(a1, a2, a3, a4, a5, a6, a7));
}

static long
hook_pwrite64(long a1, long a2, long a3, long a4, long a5, long a6, long a7)
{
	int fd = (int)a2;
	void *buf = (void *)a3;
	size_t count = (size_t)a4;
	off_t offset = (off_t)a5;

	if (is_chfs_fd(&fd))
		return (hook_ret(chfs_pwrite(fd, buf, count, offset), a1));
	return (next_sys_call(a1, a2, a3, a4, a5, a6, a7));
}

static long
hook_readv(long a1, long a2, long a3, long a4, long a5, long a6, long a7)
{
	int fd = (int)a2;
	struct iovec *iov = (struct iovec *)a3;
	int iovcnt = (int)a4;
	off_t offset = (off_t)a5;
#if 0
	int flags = (off_t)a6;
#endif
	ssize_t s = 0, ss = 0;
	int i;

	if (is_chfs_fd(&fd)) {
		for (i = 0; i < iovcnt; ++i) {
			s = chfs_pread(fd, iov[i].iov_base, iov[i].iov_len,
				offset);
			if (s > 0)
				ss += s;
			if (s <= 0 || s < iov[i].iov_len)
				break;
		}
		return (hook_ret(s < 0 ? s : ss, a1));
	}
	return (next_sys_call(a1, a2, a3, a4, a5, a6, a7));
}

static long
hook_writev(long a1, long a2, long a3, long a4, long a5, long a6, long a7)
{
	int fd = (int)a2;
	struct iovec *iov = (struct iovec *)a3;
	int iovcnt = (int)a4;
	off_t offset = (off_t)a5;
#if 0
	int flags = (off_t)a6;
#endif
	ssize_t s = 0, ss = 0;
	int i;

	if (is_chfs_fd(&fd)) {
		for (i = 0; i < iovcnt; ++i) {
			s = chfs_pwrite(fd, iov[i].iov_base, iov[i].iov_len,
				offset);
			if (s > 0)
				ss += s;
			if (s <= 0 || s < iov[i].iov_len)
				break;
		}
		return (hook_ret(s < 0 ? s : ss, a1));
	}
	return (next_sys_call(a1, a2, a3, a4, a5, a6, a7));
}

static long
hook_access(long a1, long a2, long a3, long a4, long a5, long a6, long a7)
{
	char *path = (char *)a2;
	int mode = (int)a3;

	if (IS_CHFS(path)) {
		return (hook_ret(chfs_access(path, mode), a1));
	}
	return (next_sys_call(a1, a2, a3, a4, a5, a6, a7));
}

static long
hook_faccessat(long a1, long a2, long a3, long a4, long a5, long a6, long a7)
{
	int dirfd = (int)a2;
	char *path = (char *)a3, *p;
	int mode = (int)a4;
#if 0
	int flags = (int)a5;
#endif
	int ret;

	if (path && path[0] == '/') {
		if (IS_CHFS(path))
			return (hook_ret(chfs_access(path, mode), a1));
	} else if (dirfd == AT_FDCWD && is_cwd_chfs)
	       return (hook_ret(chfs_access(path, mode), a1));
	else if (is_chfs_fd(&dirfd)) {
		p = chfs_path_at(dirfd, path);
		if (p != NULL) {
			ret = chfs_access(p, mode);
			free(p);
			return (hook_ret(ret, a1));
		}
	}
	return (next_sys_call(a1, a2, a3, a4, a5, a6, a7));
}

static long
hook_unlink(long a1, long a2, long a3, long a4, long a5, long a6, long a7)
{
	char *path = (char *)a2;

	if (IS_CHFS(path)) {
		return (hook_ret(chfs_unlink(path), a1));
	}
	return (next_sys_call(a1, a2, a3, a4, a5, a6, a7));
}

static long
hook_symlink(long a1, long a2, long a3, long a4, long a5, long a6, long a7)
{
	char *target = (char *)a2;
	char *linkpath = (char *)a3;

	if (IS_CHFS(linkpath)) {
		return (hook_ret(chfs_symlink(target, linkpath), a1));
	}
	return (next_sys_call(a1, a2, a3, a4, a5, a6, a7));
}

static long
hook_symlinkat(long a1, long a2, long a3, long a4, long a5, long a6, long a7)
{
	char *target = (char *)a2;
	int newdirfd = (int)a3;
	char *linkpath = (char *)a4, *p;
	int ret;

	if (linkpath && linkpath[0] == '/') {
		if (IS_CHFS(linkpath))
			return (hook_ret(chfs_symlink(target, linkpath), a1));
	} else if (newdirfd == AT_FDCWD && is_cwd_chfs)
	       return (hook_ret(chfs_symlink(target, linkpath), a1));
	else if (is_chfs_fd(&newdirfd)) {
		p = chfs_path_at(newdirfd, linkpath);
		if (p != NULL) {
			ret = chfs_symlink(target, p);
			free(p);
			return (hook_ret(ret, a1));
		}
	}
	return (next_sys_call(a1, a2, a3, a4, a5, a6, a7));
}

static long
hook_readlink(long a1, long a2, long a3, long a4, long a5, long a6, long a7)
{
	char *path = (char *)a2;
	char *buf = (char *)a3;
	size_t bufsize = (size_t)a4;

	if (IS_CHFS(path)) {
		return (hook_ret(chfs_readlink(path, buf, bufsize), a1));
	}
	return (next_sys_call(a1, a2, a3, a4, a5, a6, a7));
}

static long
hook_readlinkat(long a1, long a2, long a3, long a4, long a5, long a6, long a7)
{
	int dirfd = (int)a2;
	char *path = (char *)a3, *p;
	char *buf = (char *)a4;
	size_t bufsize = (size_t)a5;
	int ret;

	if (path && path[0] == '/') {
		if (IS_CHFS(path))
			return (hook_ret(
				chfs_readlink(path, buf, bufsize), a1));
	} else if (dirfd == AT_FDCWD && is_cwd_chfs)
	       return (hook_ret(chfs_readlink(path, buf, bufsize), a1));
	else if (is_chfs_fd(&dirfd)) {
		p = chfs_path_at(dirfd, path);
		if (p != NULL) {
			ret = chfs_readlink(p, buf, bufsize);
			free(p);
			return (hook_ret(ret, a1));
		}
	}
	return (next_sys_call(a1, a2, a3, a4, a5, a6, a7));
}

static long
hook_statfs(long a1, long a2, long a3, long a4, long a5, long a6, long a7)
{
	char *path = (char *)a2;
#if 0
	struct statfs *buf = (struct statfs *)a3;
#endif

	if (IS_CHFS(path)) {
		/* XXX */
		return (next_sys_call(a1, (long)"/", a3, a4, a5, a6, a7));
	}
	return (next_sys_call(a1, a2, a3, a4, a5, a6, a7));
}

/*
 * getcwd(2), which returns the length including the terminating null.  The
 * working directory in CHFS is returned when it is changed by chdir, or
 * when the working directory of the kernel is in LIBZPDIRS.
 */
static long
hook_getcwd(long a1, long a2, long a3, long a4, long a5, long a6, long a7)
{
	char *buf = (char *)a2, *p;
	const char *prefix = hook_dir_len == 0 ? CHFS_DIR : "", *q;
	size_t size = (size_t)a3, len;

	if (!is_cwd_chfs || (hook_dir_len == 0 && !cwd_changed))
		return (next_sys_call(a1, a2, a3, a4, a5, a6, a7));
	if (buf == NULL)
		return (-EFAULT);
	p = chfs_path_at(AT_FDCWD, "");
	if (p == NULL)
		return (hook_ret(-1, a1));
	/* "/chfs", not "/chfs/", for the root without LIBZPDIRS */
	q = prefix[0] != '\0' && strcmp(p, "/") == 0 ? "" : p;
	len = strlen(prefix) + strlen(q) + 1;
	if (len > size) {
		free(p);
		return (-ERANGE);
	}
	strcpy(buf, prefix);
	strcat(buf, q);
	free(p);
	return (len);
}

static long
hook_chdir(long a1, long a2, long a3, long a4, long a5, long a6, long a7)
{
	char *path = (char *)a2;
	int ret;
	long r;

	/* a relative path is also in CHFS when is_cwd_chfs is set */
	if (IS_CHFS(path)) {
		ret = chfs_chdir(path);
		if (ret == 0)
			is_cwd_chfs = cwd_changed = 1;
		return (hook_ret(ret, a1));
	}
	r = next_sys_call(a1, a2, a3, a4, a5, a6, a7);
	if (r == 0)
		is_cwd_chfs = 0;
	return (r);
}

static long
hook_fchdir(long a1, long a2, long a3, long a4, long a5, long a6, long a7)
{
	int fd = (int)a2, ret;
	long r;

	if (is_chfs_fd(&fd)) {
		ret = chfs_fchdir(fd);
		if (ret == 0)
			is_cwd_chfs = cwd_changed = 1;
		return (hook_ret(ret, a1));
	}
	r = next_sys_call(a1, a2, a3, a4, a5, a6, a7);
	if (r == 0)
		is_cwd_chfs = 0;
	return (r);
}

static long
hook_openat(long a1, long a2, long a3, long a4, long a5, long a6, long a7)
{
	int fd = (int)a2;
	char *path = (char *)a3, *p;
	int flags = (int)a4;
	mode_t mode = (mode_t)a5;
	int ret;

	if (path && path[0] == '/') {
		if (IS_CHFS(path))
			return (hook_open_internal(path, flags, mode, a1));
	} else if (fd == AT_FDCWD && is_cwd_chfs)
	       return (hook_open_internal(path, flags, mode, a1));
	else if (is_chfs_fd(&fd)) {
		p = chfs_path_at(fd, path);
		if (p != NULL) {
			ret = hook_open_internal(p, flags, mode, a1);
			free(p);
			return (ret);
		}
	}
	return (next_sys_call(a1, a2, a3, a4, a5, a6, a7));
}

static long
hook_mkdirat(long a1, long a2, long a3, long a4, long a5, long a6, long a7)
{
	int fd = (int)a2;
	char *path = (char *)a3, *p;
	mode_t mode = (mode_t)a4;
	int ret;

	if (path && path[0] == '/') {
		if (IS_CHFS(path))
			return (hook_ret(chfs_mkdir(path, mode), a1));
	} else if (fd == AT_FDCWD && is_cwd_chfs)
	       return (hook_ret(chfs_mkdir(path, mode), a1));
	else if (is_chfs_fd(&fd)) {
		p = chfs_path_at(fd, path);
		if (p != NULL) {
			ret = chfs_mkdir(p, mode);
			free(p);
			return (hook_ret(ret, a1));
		}
	}
	return (next_sys_call(a1, a2, a3, a4, a5, a6, a7));
}

static int
hook_unlinkat_internal(const char *path, int flags, long a1)
{
	if (flags & AT_REMOVEDIR)
		return (hook_ret(chfs_rmdir(path), a1));
	return (hook_ret(chfs_unlink(path), a1));
}

static long
hook_unlinkat(long a1, long a2, long a3, long a4, long a5, long a6, long a7)
{
	int fd = (int)a2;
	char *path = (char *)a3, *p;
	int flags = (int)a4, ret;

	if (path && path[0] == '/') {
		if (IS_CHFS(path))
			return (hook_unlinkat_internal(path, flags, a1));
	} else if (fd == AT_FDCWD && is_cwd_chfs)
		return (hook_unlinkat_internal(path, flags, a1));
	else if (is_chfs_fd(&fd)) {
		p = chfs_path_at(fd, path);
		if (p != NULL) {
			ret = hook_unlinkat_internal(p, flags, a1);
			free(p);
			return (ret);
		}
	}
	return (next_sys_call(a1, a2, a3, a4, a5, a6, a7));
}

static long
hook_lseek(long a1, long a2, long a3, long a4, long a5, long a6, long a7)
{
	int fd  = (int)a2;
	off_t offset = (off_t)a3;
	int whence = (int)a4;

	if (is_chfs_fd(&fd))
		return (hook_ret(chfs_seek(fd, offset, whence), a1));
	return (next_sys_call(a1, a2, a3, a4, a5, a6, a7));
}

static long
hook_fsync(long a1, long a2, long a3, long a4, long a5, long a6, long a7)
{
	int fd = (int)a2;

	if (is_chfs_fd(&fd))
		return (hook_ret(chfs_fsync(fd), a1));
	return (next_sys_call(a1, a2, a3, a4, a5, a6, a7));
}

static long
hook_truncate(long a1, long a2, long a3, long a4, long a5, long a6, long a7)
{
	char *path = (char *)a2;
	off_t length = (off_t)a3;

	if (IS_CHFS(path)) {
		return (hook_ret(chfs_truncate(path, length), a1));
	}
	return (next_sys_call(a1, a2, a3, a4, a5, a6, a7));
}

static long
hook_ftruncate(long a1, long a2, long a3, long a4, long a5, long a6, long a7)
{
	int fd = (int)a2;
	off_t length = (off_t)a3;

	if (is_chfs_fd(&fd))
		return (hook_ret(chfs_ftruncate(fd, length), a1));
	return (next_sys_call(a1, a2, a3, a4, a5, a6, a7));
}

static long
hook_fstat(long a1, long a2, long a3, long a4, long a5, long a6, long a7)
{
	int fd = (int)a2;
	struct stat *st = (struct stat *)a3;

	if (is_chfs_fd(&fd))
		return (hook_ret(chfs_fstat(fd, st), a1));
	return (next_sys_call(a1, a2, a3, a4, a5, a6, a7));
}

static long
hook_lstat(long a1, long a2, long a3, long a4, long a5, long a6, long a7)
{
	char *path = (char *)a2;
	struct stat *st = (struct stat *)a3;

	if (IS_CHFS(path)) {
		return (hook_ret(chfs_lstat(path, st), a1));
	}
	return (next_sys_call(a1, a2, a3, a4, a5, a6, a7));
}

static long
hook_mkdir(long a1, long a2, long a3, long a4, long a5, long a6, long a7)
{
	char *path = (char *)a2;
	mode_t mode = (mode_t)a3;

	if (IS_CHFS(path)) {
		return (hook_ret(chfs_mkdir(path, mode), a1));
	}
	return (next_sys_call(a1, a2, a3, a4, a5, a6, a7));
}

static long
hook_rmdir(long a1, long a2, long a3, long a4, long a5, long a6, long a7)
{
	char *path = (char *)a2;

	if (IS_CHFS(path)) {
		return (hook_ret(chfs_rmdir(path), a1));
	}
	return (next_sys_call(a1, a2, a3, a4, a5, a6, a7));
}

static long
hook_creat(long a1, long a2, long a3, long a4, long a5, long a6, long a7)
{
	char *path = (char *)a2;
	mode_t mode = (mode_t)a3;
	int ret;

	if (IS_CHFS(path)) {
		ret = chfs_create(path, O_CREAT|O_WRONLY|O_TRUNC, mode);
		if (ret < 0)
			return (hook_ret(ret, a1));
		return (hook_ret(map_new_fd(ret, 0), a1));
	}
	return (next_sys_call(a1, a2, a3, a4, a5, a6, a7));
}

static long
hook_nop_path(long a1, long a2, long a3, long a4, long a5, long a6, long a7)
{
	char *path = (char *)a2;

	if (IS_CHFS(path))
		return (hook_ret(0, a1));
	return (next_sys_call(a1, a2, a3, a4, a5, a6, a7));
}

static long
hook_nop_fd(long a1, long a2, long a3, long a4, long a5, long a6, long a7)
{
	int fd = (int)a2;

	if (is_chfs_fd(&fd))
		return (hook_ret(0, a1));
	return (next_sys_call(a1, a2, a3, a4, a5, a6, a7));
}

static long
hook_nop_at(long a1, long a2, long a3, long a4, long a5, long a6, long a7)
{
	int fd = (int)a2;
	char *path = (char *)a3;

	if (path && path[0] == '/') {
		if (IS_CHFS(path))
			return (hook_ret(0, a1));
	} else if ((fd == AT_FDCWD && is_cwd_chfs) || is_chfs_fd(&fd))
		return (hook_ret(0, a1));
	return (next_sys_call(a1, a2, a3, a4, a5, a6, a7));
}

static void
hook_disp_notsupp(long a1)
{
	_DEBUG(fprintf(stderr, "Not supported: %s\n", syscall_string(a1)));
	_DEBUG(fflush(stderr));
}

static long
hook_notsupp_path(long a1, long a2, long a3, long a4, long a5, long a6, long a7)
{
	char *path = (char *)a2;

	if (IS_CHFS(path)) {
		hook_disp_notsupp(a1);
		return (hook_ret(-ENOTSUP, a1));
	}
	return (next_sys_call(a1, a2, a3, a4, a5, a6, a7));
}

static long
hook_notsupp_path2(long a1, long a2, long a3, long a4, long a5, long a6,
	long a7)
{
	char *path1 = (char *)a2;
	char *path2 = (char *)a3;

	if (IS_CHFS(path1) || IS_CHFS(path2)) {
		hook_disp_notsupp(a1);
		return (hook_ret(-ENOTSUP, a1));
	}
	return (next_sys_call(a1, a2, a3, a4, a5, a6, a7));
}

static long
hook_notsupp_fd(long a1, long a2, long a3, long a4, long a5, long a6, long a7)
{
	int fd = (int)a2;

	if (is_chfs_fd(&fd)) {
		hook_disp_notsupp(a1);
		return (hook_ret(-ENOTSUP, a1));
	}
	return (next_sys_call(a1, a2, a3, a4, a5, a6, a7));
}

static long
hook_notsupp_fd2(long a1, long a2, long a3, long a4, long a5, long a6, long a7)
{
	int fd = (int)a3;

	if (is_chfs_fd(&fd)) {
		hook_disp_notsupp(a1);
		return (hook_ret(-ENOTSUP, a1));
	}
	return (next_sys_call(a1, a2, a3, a4, a5, a6, a7));
}

static long
hook_notsupp_at(long a1, long a2, long a3, long a4, long a5, long a6, long a7)
{
	int fd = (int)a2;
	char *path = (char *)a3;

	if (path && path[0] == '/') {
		if (IS_CHFS(path)) {
			hook_disp_notsupp(a1);
			return (hook_ret(-ENOTSUP, a1));
		}
	} else if ((fd == AT_FDCWD && is_cwd_chfs) || is_chfs_fd(&fd)) {
		hook_disp_notsupp(a1);
		return (hook_ret(-ENOTSUP, a1));
	}
	return (next_sys_call(a1, a2, a3, a4, a5, a6, a7));
}

static long
hook_notsupp_at2(long a1, long a2, long a3, long a4, long a5, long a6, long a7)
{
	int fd1 = (int)a2;
	char *path1 = (char *)a3;
	int fd2 = (int)a4;
	char *path2 = (char *)a5;

	if ((path1 && path1[0] == '/' && IS_CHFS(path1)) ||
		(path1 && path1[0] != '/' &&
		 ((fd1 == AT_FDCWD && is_cwd_chfs) || is_chfs_fd(&fd1)))) {
		hook_disp_notsupp(a1);
		return (hook_ret(-ENOTSUP, a1));
	}
	if ((path2 && path2[0] == '/' && IS_CHFS(path2)) ||
		(path2 && path2[0] != '/' &&
		 ((fd2 == AT_FDCWD && is_cwd_chfs) || is_chfs_fd(&fd2)))) {
		hook_disp_notsupp(a1);
		return (hook_ret(-ENOTSUP, a1));
	}
	return (next_sys_call(a1, a2, a3, a4, a5, a6, a7));
}

static long
hook_getdents64(long a1, long a2, long a3, long a4, long a5, long a6, long a7)
{
	int fd = a2;
	char *dirp = (char *)a3;
	ssize_t count = a4;

	if (is_chfs_fd(&fd))
		return (hook_ret(chfs_linux_getdents64(fd, dirp, count), a1));
	return (next_sys_call(a1, a2, a3, a4, a5, a6, a7));
}

static long
hook_newfstatat(long a1, long a2, long a3, long a4, long a5, long a6, long a7)
{
	int fd = (int)a2;
	char *path = (char *)a3, *p;
	struct stat *buf = (struct stat *)a4;
	int flags = (int)a5;
	int ret;

	if (path && path[0] == '/') {
		if (IS_CHFS(path))
			return (hook_ret(chfs_stat(path, buf), a1));
	} else if ((fd == AT_FDCWD && is_cwd_chfs) || is_chfs_fd(&fd)) {
		if (path == NULL && (flags & AT_EMPTY_PATH)) {
			if (fd == AT_FDCWD && is_cwd_chfs)
				return (hook_ret(chfs_stat(".", buf), a1));
			return (hook_ret(chfs_fstat(fd, buf), a1));
		}
		p = chfs_path_at(fd, path);
		if (p == NULL)
			return (hook_ret(-1, a1));
		ret = chfs_stat(p, buf);
		free(p);
		return (hook_ret(ret, a1));
	}
	return (next_sys_call(a1, a2, a3, a4, a5, a6, a7));
}

/* used only by __hook_cleanup(), which is disabled */
static int clone_called = 0;
static long clone_pid;
/* process that initializes CHFS, or the child of fork */
static pid_t chfs_pid;
/* number of children of clone with CLONE_VM that may be running, see below */
static int spawn_active = 0;

/*
 * posix_spawn of a process using CHFS is executed as fork with CLONE_VFORK,
 * see hook_clone().  The child does not return through hook_clone().
 * spawn_fork_pending is set by the parent during the clone, and the child
 * initializes CHFS at the first system call.  spawn_fork_thread is the
 * thread calling posix_spawn, which distinguishes the child from the child
 * of clone with CLONE_VM by another thread meanwhile, since the child of
 * clone runs with the thread pointer of the caller.  spawn_err is shared
 * memory for the child to report the error to the parent, not a file
 * descriptor, which may be changed by file actions.  spawn_mutex serializes
 * them since they are global.
 */
static int spawn_fork_pending, spawn_child;
static pthread_t spawn_fork_thread;
static int *spawn_err;
static pthread_mutex_t spawn_mutex = PTHREAD_MUTEX_INITIALIZER;
/* errno of the libc of the application, see hook_exit() */
static int *(*app_errno_location)(void);

#ifndef CLONE_CLEAR_SIGHAND
#define CLONE_CLEAR_SIGHAND	0x100000000ULL
#endif
#ifndef CLONE_INTO_CGROUP
#define CLONE_INTO_CGROUP	0x200000000ULL
#endif
#ifndef CLONE_PIDFD
#define CLONE_PIDFD		0x00001000
#endif
/* exit status of the child of posix_spawn of glibc when it fails */
#define SPAWN_ERROR	127

/*
 * clone by posix_spawn of glibc, with a new stack.  It is clone3, or clone
 * when clone3 is not available.  CLONE_PIDFD is set by pidfd_spawn, and
 * CLONE_INTO_CGROUP by posix_spawnattr_setcgroup_np(), which use clone3.
 */
static int
is_glibc_spawn(long a1, long a2, long a3)
{
	uint64_t *ca = (uint64_t *)a2;	/* struct clone_args */

	if (a1 == SYS_clone3)
		return ((ca[0] & ~(CLONE_PIDFD | CLONE_INTO_CGROUP)) ==
			(CLONE_VM | CLONE_VFORK | CLONE_CLEAR_SIGHAND) &&
			ca[4] /* exit_signal */ == SIGCHLD &&
			ca[5] /* stack */ != 0);
	return (a1 == SYS_clone &&
		(uint64_t)a2 == (CLONE_VM | CLONE_VFORK | SIGCHLD) && a3 != 0);
}

static int
chfs_fd_in_use(void)
{
	int fd, n = fd_list_num();

	for (fd = 0; fd < n; ++fd)
		if (fd_get(fd) != -1)
			return (1);
	return (0);
}

/* shared memory to report the error of the child, see hook_clone() */
static int
spawn_err_init(void)
{
	void *p;

	if (spawn_err != NULL)
		return (0);
	p = mmap(NULL, sizeof(*spawn_err), PROT_READ | PROT_WRITE,
		MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	if (p == MAP_FAILED)
		return (-1);
	spawn_err = p;
	return (0);
}

/*
 * the child of fork has no other thread.  spawn_err is shared with the
 * parent, which is not used by the child.
 */
static void
spawn_reset_child(void)
{
	chfs_pid = getpid();
	spawn_active = 0;
	spawn_fork_pending = 0;
	spawn_child = 0;
	if (spawn_err != NULL)
		munmap(spawn_err, sizeof(*spawn_err));
	spawn_err = NULL;
	pthread_mutex_init(&spawn_mutex, NULL);
}

/* called at the first system call of the child of posix_spawn as fork */
static void
spawn_fork_child_init(void)
{
	int *err = spawn_err;

	spawn_err = NULL;
	spawn_reset_child();
	spawn_child = 1;
	spawn_err = err;
	/* margo is initialized at the first RPC */
	chfs_fork_child();
}

/*
 * margo of the child of fork is initialized at the first RPC, not in
 * hook_clone().  The child often closes all file descriptors before exec,
 * such as prterun of Open MPI, which would close the sockets of margo
 * initialized before, and accessing CHFS after that would abort.  When the
 * child creates a thread before an RPC, it is initialized just before by
 * the thread of fork, since the new thread cannot initialize it, see
 * chfs_init_margo().  It is not initialized in hook_clone() of fork, since
 * fork() of glibc takes the malloc locks of the application before the
 * clone system call, and releases them in the child after it returns.
 * chfs_init_margo() creates threads, and the dynamic linker, which is shared
 * by the namespace of libcz, allocates the TLS by malloc of the application,
 * which would wait for the locks forever.
 *
 * exit() calls the destructors of the libraries of the namespace of libcz,
 * such as libfabric, which cannot be initialized after that.  margo is
 * initialized by an exit handler before them, when a file descriptor of
 * CHFS is open, so that hook_exit() can flush it.  The exit handler is
 * registered at the first fork, since the exit handlers are called in the
 * reverse order of the registration, and the one calling the destructors is
 * registered after the constructor of libcz.  It is registered by the
 * prepare handler of fork, not in hook_clone(), since fork() of glibc takes
 * the malloc locks after calling it, and the registration may call malloc.
 * hook_clone() registers it for other clones, such as _Fork(), which do not
 * take the locks.
 */
static int margo_init_pending;
static int (*app_cxa_atexit)(void (*)(void *), void *, void *);
static int exit_handler_registered;

static void
exit_handler(void *arg)
{
	if (margo_init_pending && chfs_fd_in_use()) {
		margo_init_pending = 0;
		chfs_init_margo();
	}
}

static void
exit_handler_register(void)
{
	if (app_cxa_atexit == NULL || __atomic_exchange_n(
			&exit_handler_registered, 1, __ATOMIC_SEQ_CST))
		return;
	app_cxa_atexit(exit_handler, NULL, NULL);
}

/*
 * The TLS of Argobots, which is loaded by dlmopen, is allocated by malloc of
 * the libc of the application at the first access by each thread.  It is
 * allocated here, since fork() of glibc takes the malloc locks after calling
 * it, and chfs_fork_prepare() in hook_clone() accesses the TLS, which
 * deadlocks when a new thread forks at first.
 */
static void
atfork_prepare(void)
{
	ABT_xstream xstream;

	ABT_self_get_xstream(&xstream);
	exit_handler_register();
}

static void
app_libc_init(void)
{
	int (*reg)(void (*)(void), void (*)(void), void (*)(void), void *);
	void *h;

	/* libc of the application, not of the namespace of libcz */
	h = dlmopen(LM_ID_BASE, "libc.so.6", RTLD_NOW | RTLD_NOLOAD);
	if (h == NULL)
		return;
	app_errno_location = (int *(*)(void))dlsym(h, "__errno_location");
	app_cxa_atexit = (int (*)(void (*)(void *), void *, void *))dlsym(h,
		"__cxa_atexit");
	/* pthread_atfork() calls it, which is not in libc.so */
	reg = (int (*)(void (*)(void), void (*)(void), void (*)(void),
		void *))dlsym(h, "__register_atfork");
	if (reg != NULL)
		reg(atfork_prepare, NULL, NULL, NULL);
}

static long
hook_clone(long a1, long a2, long a3, long a4, long a5, long a6, long a7)
{
	int new_process, vm_child, spawn_fork = 0;
	uint64_t flags = 0;
	/* not clone_pid, which may be changed by clone in other threads */
	long pid;

	/*
	 * vfork shares the memory and the stack with the parent.  The child
	 * returns through this hook and calls chfs_fork_child(), which
	 * overwrites the stack and the state of libchfs of the parent.  Use
	 * fork instead, which is a valid implementation of vfork.  vfork of
	 * glibc does not take the malloc locks, though another thread may hold
	 * one of them at fork, which is not reset in the child.
	 */
	if (a1 == SYS_vfork)
		a1 = SYS_fork;
	if (a1 == SYS_clone)
		flags = a2;
	else if (a1 == SYS_clone3)
		flags = *(uint64_t *)a2;
	/* a new process, not a thread */
	new_process = a1 == SYS_fork || !(flags & CLONE_VM);
	/*
	 * a new process sharing the memory, such as posix_spawn.  The child
	 * returns to the caller directly without returning here.  While it
	 * is running, hook_function() checks the process ID.  It is running
	 * until the parent returns with CLONE_VFORK, otherwise it is unknown
	 * and the process ID is always checked after that.
	 */
	vm_child = !new_process && !(flags & CLONE_THREAD);
	/* a thread of the child of fork, see margo_init_pending */
	if ((flags & CLONE_THREAD) && margo_init_pending) {
		margo_init_pending = 0;
		chfs_init_margo();
	}
	/*
	 * The child of posix_spawn shares the memory with the parent, and
	 * cannot access CHFS without changing the state of the parent.  When
	 * a file descriptor of CHFS is open, or the working directory is
	 * passed by exec, posix_spawn is executed as fork with CLONE_VFORK, so
	 * that they are inherited by exec, and file actions access CHFS.  The
	 * parent is still suspended until the child calls exec or exits.  The
	 * child returns to the caller directly as with CLONE_VM, since zpoline
	 * has pushed the return address to the new stack.
	 */
	if (vm_child && is_glibc_spawn(a1, a2, a3) &&
		(chfs_fd_in_use() || cwd_export_needed())) {
		pthread_mutex_lock(&spawn_mutex);
		/* otherwise, executed as before */
		if (spawn_err_init() == 0)
			spawn_fork = 1;
		else
			pthread_mutex_unlock(&spawn_mutex);
	}
	if (spawn_fork) {
		*spawn_err = 0;
		spawn_fork_thread = pthread_self();
		if (a1 == SYS_clone)
			a2 &= ~CLONE_VM;
		else
			*(uint64_t *)a2 &= ~CLONE_VM;
		flags &= ~CLONE_VM;
		vm_child = 0;
		new_process = 1;
		__atomic_store_n(&spawn_fork_pending, 1, __ATOMIC_SEQ_CST);
	}
	if (new_process) {
		exit_handler_register();
		chfs_fork_prepare();
	} else if (vm_child) {
		__atomic_add_fetch(&spawn_active, 1, __ATOMIC_SEQ_CST);
	}
	pid = next_sys_call(a1, a2, a3, a4, a5, a6, a7);
	if (vm_child && (pid < 0 || (flags & CLONE_VFORK)))
		__atomic_sub_fetch(&spawn_active, 1, __ATOMIC_SEQ_CST);

	clone_pid = pid;
	++clone_called;
	if (spawn_fork) {
		/* the child of spawn_fork does not return here */
		__atomic_store_n(&spawn_fork_pending, 0, __ATOMIC_SEQ_CST);
		/* restore the flags, which glibc may use again by fallback */
		if (a1 == SYS_clone3)
			*(uint64_t *)a2 |= CLONE_VM;
	}
	if (pid == 0) {
		spawn_reset_child();
		chfs_fork_child();
		margo_init_pending = 1;
	} else if (new_process) {
		if (pid < 0)
			chfs_fork_cancel();
		else
			chfs_fork_parent();
	}
	if (spawn_fork) {
		/*
		 * the child exits without exec when exec or a file action
		 * fails.  posix_spawn of glibc returns the error, which the
		 * child reports by spawn_err, see hook_exit().  The child has
		 * exited or called exec since the parent is suspended until
		 * then.
		 */
		if (pid > 0 && *spawn_err > 0) {
			waitpid(pid, NULL, 0);
			/* glibc does not close the pidfd when clone fails */
			if (a1 == SYS_clone3 &&
				(*(uint64_t *)a2 & CLONE_PIDFD))
				close(*(int *)((uint64_t *)a2)[1] /* pidfd */);
			pid = -*spawn_err;
		}
		pthread_mutex_unlock(&spawn_mutex);
	}
	return (pid);
}

static long
hook_exit(long a1, long a2, long a3, long a4, long a5, long a6, long a7)
{
	/*
	 * file descriptors of CHFS are closed by exit without close.  The child
	 * of clone with CLONE_VM, such as posix_spawn, shares the memory of the
	 * parent, and should not change the state of the parent.
	 */
	if (getpid() == chfs_pid)
		chfs_exec_prepare();
	/*
	 * the child of posix_spawn as fork exits by SPAWN_ERROR without exec
	 * when it fails.  errno is reported to the parent.
	 */
	if (spawn_child && spawn_err != NULL && (int)a2 == SPAWN_ERROR) {
		int err = app_errno_location ? *app_errno_location() : 0;

		*spawn_err = err > 0 ? err : ECHILD;
	}
	return (next_sys_call(a1, a2, a3, a4, a5, a6, a7));
}

/*
 * File descriptors of CHFS without FD_CLOEXEC are inherited by exec.  Their
 * state is written to a memfd, which is passed to the new program by the
 * environment variable CHFS_EXEC_FD.  The format is
 *
 *	CHFS_EXEC <pid> <fd of the shared memory of file positions>
 *	F <fd of libchfs> <length>
 *	<state by chfs_fd_export()>
 *	M <fd> <fd of libchfs>
 *
 * The emulating file descriptors are replaced by /dev/null with O_PATH,
 * which fails by EBADF when the new program is not hooked.  Those not
 * exported, e.g., directories, are also replaced, so that the numbers are not
 * reused by the new program.
 */
#define EXEC_ENV	"CHFS_EXEC_FD"
#define EXEC_MAGIC	"CHFS_EXEC"
#define EXEC_MEMFD	"chfs_exec"
#define DEV_NULL	makedev(1, 3)

/* file descriptors of CHFS without FD_CLOEXEC, replaced at exec */
static int *exec_fds, exec_nfds, exec_shared_fd;

static int
is_dev_null(int fd, int o_path)
{
	struct stat sb;
	int flags;

	if (fstat(fd, &sb) == -1 || !S_ISCHR(sb.st_mode) ||
		sb.st_rdev != DEV_NULL)
		return (0);
	flags = fcntl(fd, F_GETFL);
	return (flags != -1 && ((flags & O_PATH) != 0) == o_path);
}

static int
is_memfd(int fd, const char *name)
{
	char p[64], l[64];
	ssize_t s;

	snprintf(p, sizeof p, "/proc/self/fd/%d", fd);
	s = readlink(p, l, sizeof l - 1);
	if (s == -1)
		return (0);
	l[s] = '\0';
	snprintf(p, sizeof p, "/memfd:%s ", name);
	return (strncmp(l, p, strlen(p)) == 0);
}

/* returns the memfd of the state of inherited file descriptors, or -1 */
static int
exec_export(void)
{
	int fd, fd2, i, n = 0, nmap = 0, rfd, *t, cwd = cwd_export_needed();
	int num = fd_list_num(), max = 0, *fds2;
	char *exported, *s;

	exec_nfds = 0;
	exec_shared_fd = -1;
	if (num > 0) {
		if ((t = realloc(exec_fds, num * sizeof(int))) == NULL)
			return (-1);
		exec_fds = t;
	}
	/* the file descriptors of libchfs, which other threads may change */
	if ((fds2 = malloc((num + 1) * sizeof(int))) == NULL)
		return (-1);
	for (fd = 0; fd < num; ++fd)
		if ((fd2 = fd_get(fd)) != -1 && !fd_get_cloexec(fd) &&
			is_dev_null(fd, 0)) {
			fds2[n] = fd2;
			if (fd2 > max)
				max = fd2;
			exec_fds[n++] = fd;
		}
	exec_nfds = n;
	if ((n == 0 && !cwd) ||
		(exported = calloc(max + 1, 1)) == NULL) {
		free(fds2);
		return (-1);
	}
	/* FD_CLOEXEC is cleared just before exec, see hook_exec() */
	rfd = memfd_create(EXEC_MEMFD, MFD_CLOEXEC);
	if (rfd == -1) {
		free(exported);
		free(fds2);
		return (-1);
	}
	exec_shared_fd = chfs_exec_shared_fd();
	dprintf(rfd, "%s %d %d\n", EXEC_MAGIC, getpid(), exec_shared_fd);
	/* the working directory in CHFS, or the one of the kernel */
	if (cwd && is_cwd_chfs && (s = chfs_path_at(AT_FDCWD, "")) != NULL) {
		dprintf(rfd, "C %zu\n%s\n", strlen(s), s);
		free(s);
	} else if (cwd && !is_cwd_chfs)
		dprintf(rfd, "L\n");
	else
		cwd = 0;
	for (i = 0; i < n; ++i) {
		fd2 = fds2[i];
		if (exported[fd2])
			continue;
		s = chfs_fd_export(fd2, exec_shared_fd >= 0);
		if (s == NULL) {
			exported[fd2] = 2;
			continue;
		}
		dprintf(rfd, "F %d %zu\n%s\n", fd2, strlen(s), s);
		free(s);
		exported[fd2] = 1;
	}
	for (i = 0; i < n; ++i) {
		fd = exec_fds[i];
		fd2 = fds2[i];
		if (exported[fd2] != 1)
			continue;
		dprintf(rfd, "M %d %d\n", fd, fd2);
		++nmap;
	}
	free(exported);
	free(fds2);
	if (nmap == 0 && !cwd) {
		close(rfd);
		return (-1);
	}
	return (rfd);
}

/* sets envp with EXEC_ENV=rfd if rfd >= 0, or without EXEC_ENV, to *ep */
static void
exec_envp(char **envp, int rfd, char ***ep)
{
	static char env[sizeof(EXEC_ENV) + 16];
	char **e;
	int i, n = 0, len = strlen(EXEC_ENV);

	if (envp)
		for (; envp[n]; ++n)
			;
	*ep = e = malloc((n + 2) * sizeof(*e));
	if (e == NULL)
		return;
	for (i = 0, n = 0; envp && envp[i]; ++i)
		if (strncmp(envp[i], EXEC_ENV, len) != 0 ||
			envp[i][len] != '=')
			e[n++] = envp[i];
	if (rfd >= 0) {
		snprintf(env, sizeof env, "%s=%d", EXEC_ENV, rfd);
		e[n++] = env;
	}
	e[n] = NULL;
}

/* execve and execveat */
static long
hook_exec(long a1, long a2, long a3, long a4, long a5, long a6, long a7)
{
	int rfd, i, fd;
	char **envp;
	long ret;

	rfd = exec_export();
	/*
	 * write back, and release the slots, which the new program attaches.
	 * libchfs is locked until chfs_exec_cancel(), and is not called below.
	 */
	chfs_exec_prepare();
	exec_envp((char **)(a1 == SYS_execveat ? a5 : a4), rfd, &envp);
	if (rfd >= 0) {
		/* not to be inherited by exec in other threads before this */
		fcntl(rfd, F_SETFD, 0);
		if (exec_shared_fd >= 0)
			fcntl(exec_shared_fd, F_SETFD, 0);
	}
	for (i = 0; i < exec_nfds; ++i) {
		fd = open("/dev/null", O_PATH|O_CLOEXEC);
		if (fd == -1)
			continue;
		dup3(fd, exec_fds[i], 0);
		close(fd);
	}
	if (envp != NULL) {
		if (a1 == SYS_execveat)
			a5 = (long)envp;
		else
			a4 = (long)envp;
	}
	ret = next_sys_call(a1, a2, a3, a4, a5, a6, a7);

	/* exec fails */
	chfs_exec_cancel();
	for (i = 0; i < exec_nfds; ++i)
		alloc_fd(exec_fds[i]);
	if (rfd >= 0) {
		if (exec_shared_fd >= 0)
			fcntl(exec_shared_fd, F_SETFD, FD_CLOEXEC);
		close(rfd);
	}
	free(envp);
	return (ret);
}

/* reads the state of inherited file descriptors before chfs_init() */
static char *
exec_import_read(int *rfdp)
{
	char *e = getenv(EXEC_ENV), *buf;
	int rfd, pid, tfd, n = 0;
	struct stat sb;
	ssize_t s, ss = 0;

	if (e == NULL)
		return (NULL);
	rfd = atoi(e);
	if (!is_memfd(rfd, EXEC_MEMFD) || fstat(rfd, &sb) == -1)
		return (NULL);
	buf = malloc(sb.st_size + 1);
	if (buf == NULL)
		goto close_rfd;
	while (ss < sb.st_size) {
		s = pread(rfd, buf + ss, sb.st_size - ss, ss);
		if (s <= 0)
			break;
		ss += s;
	}
	buf[ss] = '\0';
	if (sscanf(buf, EXEC_MAGIC " %d %d\n%n", &pid, &tfd, &n) != 2 ||
		n == 0)
		goto free_buf;
	if (tfd >= 0 && !is_memfd(tfd, "chfs_fd_shared"))
		tfd = -1;
	if (pid != getpid()) {
		/* passed through a program without the hook, which forked */
		if (tfd >= 0)
			close(tfd);
		goto free_buf;
	}
	if (tfd >= 0)
		chfs_exec_set_shared_fd(tfd);
	*rfdp = rfd;
	return (buf);
free_buf:
	free(buf);
close_rfd:
	close(rfd);
	return (NULL);
}

/* sets up inherited file descriptors after chfs_init() */
static void
exec_import(char *buf, int rfd)
{
	char *p = buf, *s;
	int fd, fd2, n, i, nmap = 0;
	struct { int old, new; } *map = NULL, *t;
	size_t len;

	p = strchr(p, '\n');
	while (p != NULL && *++p != '\0') {
		n = 0;
		if (sscanf(p, "F %d %zu\n%n", &fd2, &len, &n) == 2 && n > 0) {
			if (strlen(p + n) < len)
				break;
			t = realloc(map, (nmap + 1) * sizeof(*map));
			if (t == NULL)
				break;
			map = t;
			s = strndup(p + n, len);
			if (s == NULL)
				break;
			map[nmap].old = fd2;
			map[nmap++].new = chfs_fd_import(s);
			free(s);
			p += n + len;
		} else if (sscanf(p, "C %zu%n", &len, &n) == 1 && n > 0 &&
			p[n] == '\n') {
			/* "\n" in the format skips the spaces of the path */
			++n;
			if (strlen(p + n) < len)
				break;
			s = strndup(p + n, len);
			if (s == NULL)
				break;
			if (chfs_chdir(s) == 0)
				is_cwd_chfs = cwd_changed = 1;
			free(s);
			p += n + len;
		} else if (strncmp(p, "L\n", 2) == 0) {
			is_cwd_chfs = 0;
			p += 1;
		} else if (sscanf(p, "M %d %d\n%n", &fd, &fd2, &n) == 2 &&
			n > 0) {
			for (i = 0; i < nmap && map[i].old != fd2; ++i)
				;
			if (i < nmap && map[i].new >= 0 && is_dev_null(fd, 1)) {
				fd2 = map[i].new;
				if (alloc_fd_list((fd > fd2 ? fd : fd2) + 1)
					== 0 && alloc_fd(fd) != -1)
					dup_internal(fd2, fd, 0);
			}
			p = strchr(p, '\n');
		} else
			break;
	}
	/* close file descriptors not used */
	for (i = 0; i < nmap; ++i)
		if (map[i].new >= 0 && (fd_ent(map[i].new) == NULL ||
			__atomic_load_n(&fd_ent(map[i].new)->ref,
				__ATOMIC_ACQUIRE) == 0))
			chfs_close(map[i].new);
	free(map);
	free(buf);
	close(rfd);
}

static void
hook_copy_statx(struct statx *sx, struct stat *sb)
{
	sx->stx_blksize = sb->st_blksize;
	sx->stx_nlink = sb->st_nlink;
	sx->stx_uid = sb->st_uid;
	sx->stx_gid = sb->st_gid;
	sx->stx_mode = sb->st_mode;
	sx->stx_ino = sb->st_ino;
	sx->stx_size = sb->st_size;
	sx->stx_blocks = sb->st_blocks;
	sx->stx_mtime.tv_sec = sb->st_mtim.tv_sec;
	sx->stx_mtime.tv_nsec = sb->st_mtim.tv_nsec;
	sx->stx_ctime.tv_sec = sb->st_ctim.tv_sec;
	sx->stx_ctime.tv_nsec = sb->st_ctim.tv_nsec;
}

static long
hook_statx_internal(const char *path, int flags, struct statx *sx, long a1)
{
	struct stat sb;
	int ret;

	ret = ((flags & AT_SYMLINK_NOFOLLOW) ? chfs_lstat : chfs_stat)
		(path, &sb);
	if (ret < 0)
		return (hook_ret(ret, a1));
	hook_copy_statx(sx, &sb);
	return (hook_ret(ret, a1));
}

static long
hook_statx(long a1, long a2, long a3, long a4, long a5, long a6, long a7)
{
	int fd = (int)a2;
	char *path = (char *)a3, *p;
	int flags = (int)a4;
	struct statx *sx = (struct statx *)a6;
	struct stat sb;
	int ret;

	if (path && path[0] == '/') {
		if (IS_CHFS(path))
			return (hook_statx_internal(path, flags, sx, a1));
	} else if ((fd == AT_FDCWD && is_cwd_chfs) || is_chfs_fd(&fd)) {
		if (path == NULL && (flags & AT_EMPTY_PATH)) {
			if (fd == AT_FDCWD && is_cwd_chfs)
				return (hook_statx_internal
						(".", flags, sx, a1));
			ret = chfs_fstat(fd, &sb);
			if (ret < 0)
				return (hook_ret(ret, a1));
			hook_copy_statx(sx, &sb);
			return (hook_ret(ret, a1));
		}
		p = chfs_path_at(fd, path);
		if (p == NULL)
			return (hook_ret(-1, a1));
		ret = hook_statx_internal(p, flags, sx, a1);
		free(p);
		return (ret);
	}
	return (next_sys_call(a1, a2, a3, a4, a5, a6, a7));
}

/*
 * The child of clone with CLONE_VM but without CLONE_THREAD, such as
 * posix_spawn when it is not executed as fork (see hook_clone()), shares
 * the memory of the parent until exec, and should not change the state of
 * the parent nor call libchfs.  It does not share the file descriptor
 * table.  System calls are sent to the kernel except the following.  A file
 * descriptor of CHFS duplicated or changed by the child is replaced by
 * /dev/null with O_PATH, which fails by EBADF.  At exec, file descriptors of
 * CHFS not changed by the child are also replaced unless FD_CLOEXEC is set.
 * They are not inherited by the new program, but the numbers are not reused
 * there.
 */

/* a file descriptor of CHFS not changed by the child */
static int
spawn_is_chfs_fd(int fd)
{
	int flags;

	if (fd_get(fd) == -1)
		return (0);
	flags = fcntl(fd, F_GETFD);
	return (flags != -1 && (flags & FD_CLOEXEC) && is_dev_null(fd, 0));
}

/* replaces newfd, or a new file descriptor >= min if newfd < 0 */
static int
spawn_placeholder(int newfd, int min, int cloexec)
{
	int fd = open("/dev/null", O_PATH|O_CLOEXEC), ret;

	if (fd == -1)
		return (-errno);
	if (newfd >= 0)
		ret = dup3(fd, newfd, cloexec ? O_CLOEXEC : 0);
	else
		ret = fcntl(fd, cloexec ? F_DUPFD_CLOEXEC : F_DUPFD, min);
	if (ret == -1)
		ret = -errno;
	close(fd);
	return (ret);
}

static long
hook_spawn_child(long a1, long a2, long a3, long a4, long a5, long a6,
	long a7)
{
	int i;

	switch (a1) {
	case SYS_dup:
		if (spawn_is_chfs_fd(a2))
			return (spawn_placeholder(-1, 0, 0));
		break;
	case SYS_dup2:
	case SYS_dup3:
		if (a2 != a3 && spawn_is_chfs_fd(a2))
			return (spawn_placeholder(a3, 0,
				a1 == SYS_dup3 && (a4 & O_CLOEXEC)));
		break;
	case SYS_fcntl:
		if (!spawn_is_chfs_fd(a2))
			break;
		switch (a3) {
		case F_DUPFD:
		case F_DUPFD_CLOEXEC:
			return (spawn_placeholder(-1, a4,
				a3 == F_DUPFD_CLOEXEC));
		case F_GETFD:
			return (fd_get_cloexec(a2) ? FD_CLOEXEC : 0);
		case F_SETFD:
			return (spawn_placeholder(a2, 0, a4 & FD_CLOEXEC) < 0 ?
				-EBADF : 0);
		}
		break;
	case SYS_ioctl:
		if ((a3 == FIOCLEX || a3 == FIONCLEX) && spawn_is_chfs_fd(a2))
			return (spawn_placeholder(a2, 0, a3 == FIOCLEX) < 0 ?
				-EBADF : 0);
		break;
	case SYS_execve:
	case SYS_execveat:
		for (i = 0; i < fd_list_num(); ++i)
			if (!fd_get_cloexec(i) && spawn_is_chfs_fd(i))
				spawn_placeholder(i, 0, 0);
		break;
	}
	return (next_sys_call(a1, a2, a3, a4, a5, a6, a7));
}

static long
hook_function(long a1, long a2, long a3, long a4, long a5, long a6, long a7)
{
	_DEBUG(printf("hook[%d]: %s(%ld, %ld, %ld, %ld, %ld, %ld)\n",
		getpid(), syscall_string(a1), a2, a3, a4, a5, a6, a7));
	_DEBUG(fflush(stdout));

	/* the first system call of the child of posix_spawn as fork */
	if (__atomic_load_n(&spawn_fork_pending, __ATOMIC_SEQ_CST) &&
		pthread_equal(pthread_self(), spawn_fork_thread) &&
		getpid() != chfs_pid)
		spawn_fork_child_init();

	if (__atomic_load_n(&spawn_active, __ATOMIC_SEQ_CST) > 0 &&
		getpid() != chfs_pid)
		return (hook_spawn_child(a1, a2, a3, a4, a5, a6, a7));

	switch (a1) {
	case SYS_read:
		return (hook_read(a1, a2, a3, a4, a5, a6, a7));
	case SYS_write:
		return (hook_write(a1, a2, a3, a4, a5, a6, a7));
	case SYS_open:
		return (hook_open(a1, a2, a3, a4, a5, a6, a7));
	case SYS_close:
		return (hook_close(a1, a2, a3, a4, a5, a6, a7));
	case SYS_stat:
		return (hook_stat(a1, a2, a3, a4, a5, a6, a7));
	case SYS_fstat:
		return (hook_fstat(a1, a2, a3, a4, a5, a6, a7));
	case SYS_lstat:
		return (hook_lstat(a1, a2, a3, a4, a5, a6, a7));
	case SYS_lseek:
		return (hook_lseek(a1, a2, a3, a4, a5, a6, a7));
	case SYS_ioctl:
		return (hook_ioctl(a1, a2, a3, a4, a5, a6, a7));
	case SYS_pread64:
		return (hook_pread64(a1, a2, a3, a4, a5, a6, a7));
	case SYS_pwrite64:
		return (hook_pwrite64(a1, a2, a3, a4, a5, a6, a7));
	case SYS_readv:
	case SYS_preadv:
	case SYS_preadv2:
		return (hook_readv(a1, a2, a3, a4, a5, a6, a7));
	case SYS_writev:
	case SYS_pwritev:
	case SYS_pwritev2:
		return (hook_writev(a1, a2, a3, a4, a5, a6, a7));
	case SYS_access:
		return (hook_access(a1, a2, a3, a4, a5, a6, a7));
	case SYS_dup:
		return (hook_dup(a1, a2, a3, a4, a5, a6, a7));
	case SYS_sendfile:
		return (hook_notsupp_fd2(a1, a2, a3, a4, a5, a6, a7));
	case SYS_dup2:
	case SYS_dup3:
		return (hook_dup2(a1, a2, a3, a4, a5, a6, a7));
	case SYS_clone:
	case SYS_fork:
	case SYS_vfork:
	case SYS_clone3:
		return (hook_clone(a1, a2, a3, a4, a5, a6, a7));
	case SYS_execve:
	case SYS_execveat:
		return (hook_exec(a1, a2, a3, a4, a5, a6, a7));
	case SYS_exit_group:
		return (hook_exit(a1, a2, a3, a4, a5, a6, a7));
#ifdef SYS_close_range
	case SYS_close_range:
		return (hook_close_range(a1, a2, a3, a4, a5, a6, a7));
#endif
	case SYS_fcntl:
		return (hook_fcntl(a1, a2, a3, a4, a5, a6, a7));
	case SYS_flock:
		return (hook_nop_fd(a1, a2, a3, a4, a5, a6, a7));
	case SYS_fsync:
	case SYS_fdatasync:
		return (hook_fsync(a1, a2, a3, a4, a5, a6, a7));
	case SYS_truncate:
		return (hook_truncate(a1, a2, a3, a4, a5, a6, a7));
	case SYS_ftruncate:
		return (hook_ftruncate(a1, a2, a3, a4, a5, a6, a7));
	case SYS_getdents:
		return (hook_notsupp_fd(a1, a2, a3, a4, a5, a6, a7));
	case SYS_getcwd:
		return (hook_getcwd(a1, a2, a3, a4, a5, a6, a7));
	case SYS_chdir:
		return (hook_chdir(a1, a2, a3, a4, a5, a6, a7));
	case SYS_fchdir:
		return (hook_fchdir(a1, a2, a3, a4, a5, a6, a7));
	case SYS_rename:
		return (hook_notsupp_path2(a1, a2, a3, a4, a5, a6, a7));
	case SYS_mkdir:
		return (hook_mkdir(a1, a2, a3, a4, a5, a6, a7));
	case SYS_rmdir:
		return (hook_rmdir(a1, a2, a3, a4, a5, a6, a7));
	case SYS_creat:
		return (hook_creat(a1, a2, a3, a4, a5, a6, a7));
	case SYS_link:
		return (hook_notsupp_path2(a1, a2, a3, a4, a5, a6, a7));
	case SYS_unlink:
		return (hook_unlink(a1, a2, a3, a4, a5, a6, a7));
	case SYS_symlink:
		return (hook_symlink(a1, a2, a3, a4, a5, a6, a7));
	case SYS_readlink:
		return (hook_readlink(a1, a2, a3, a4, a5, a6, a7));
	case SYS_chmod:
	case SYS_chown:
	case SYS_lchown:
	case SYS_utime:
		return (hook_nop_path(a1, a2, a3, a4, a5, a6, a7));
	case SYS_fchmod:
	case SYS_fchown:
		return (hook_nop_fd(a1, a2, a3, a4, a5, a6, a7));
	case SYS_mknod:
	case SYS_uselib:
		return (hook_notsupp_path(a1, a2, a3, a4, a5, a6, a7));
	case SYS_statfs:
		return (hook_statfs(a1, a2, a3, a4, a5, a6, a7));
	case SYS_fstatfs:
		return (hook_notsupp_fd(a1, a2, a3, a4, a5, a6, a7));
	case SYS_chroot:
	case SYS_swapon:
	case SYS_swapoff:
		return (hook_notsupp_path(a1, a2, a3, a4, a5, a6, a7));
	case SYS_readahead:
		return (hook_notsupp_fd(a1, a2, a3, a4, a5, a6, a7));
	case SYS_setxattr:
	case SYS_lsetxattr:
	case SYS_getxattr:
	case SYS_lgetxattr:
	case SYS_listxattr:
	case SYS_llistxattr:
	case SYS_removexattr:
	case SYS_lremovexattr:
		return (hook_nop_path(a1, a2, a3, a4, a5, a6, a7));
	case SYS_fsetxattr:
	case SYS_fgetxattr:
	case SYS_flistxattr:
	case SYS_fremovexattr:
		return (hook_nop_fd(a1, a2, a3, a4, a5, a6, a7));
	case SYS_getdents64:
		return (hook_getdents64(a1, a2, a3, a4, a5, a6, a7));
	case SYS_fadvise64:
		return (hook_nop_fd(a1, a2, a3, a4, a5, a6, a7));
	case SYS_utimes:
		return (hook_nop_path(a1, a2, a3, a4, a5, a6, a7));
	case SYS_inotify_add_watch:
	case SYS_inotify_rm_watch:
		return (hook_notsupp_fd(a1, a2, a3, a4, a5, a6, a7));
	case SYS_openat:
		return (hook_openat(a1, a2, a3, a4, a5, a6, a7));
	case SYS_mkdirat:
		return (hook_mkdirat(a1, a2, a3, a4, a5, a6, a7));
	case SYS_mknodat:
		return (hook_notsupp_at(a1, a2, a3, a4, a5, a6, a7));
	case SYS_fchownat:
	case SYS_futimesat:
		return (hook_nop_at(a1, a2, a3, a4, a5, a6, a7));
	case SYS_newfstatat:
		return (hook_newfstatat(a1, a2, a3, a4, a5, a6, a7));
	case SYS_unlinkat:
		return (hook_unlinkat(a1, a2, a3, a4, a5, a6, a7));
	case SYS_renameat:
	case SYS_linkat:
		return (hook_notsupp_at2(a1, a2, a3, a4, a5, a6, a7));
	case SYS_symlinkat:
		return (hook_symlinkat(a1, a2, a3, a4, a5, a6, a7));
	case SYS_readlinkat:
		return (hook_readlinkat(a1, a2, a3, a4, a5, a6, a7));
	case SYS_fchmodat:
		return (hook_nop_at(a1, a2, a3, a4, a5, a6, a7));
	case SYS_faccessat:
	case SYS_faccessat2:
		return (hook_faccessat(a1, a2, a3, a4, a5, a6, a7));
	case SYS_statx:
		return (hook_statx(a1, a2, a3, a4, a5, a6, a7));
	default:
		break;
	}
	return (next_sys_call(a1, a2, a3, a4, a5, a6, a7));
}

const char ver[] = PACKAGE_STRING;

int
__hook_init(long placeholder __attribute__((unused)),
	void *sys_call_hook_ptr)
{
	char *buf;
	int rfd;

	hook_init();
	buf = exec_import_read(&rfd);
	chfs_init(NULL);
	cwd_init();
	app_libc_init();
	chfs_pid = getpid();
	shared_fd = chfs_exec_shared_fd();
	if (buf != NULL)
		exec_import(buf, rfd);
	real_next_sys_call = *((syscall_fn_t *) sys_call_hook_ptr);
	*((syscall_fn_t *) sys_call_hook_ptr) = hook_function;
	return (0);
}

void __hook_cleanup(void) __attribute__((destructor));

void
__hook_cleanup(void)
{
	/* XXX - after clone, there are several cases */
#if 0
	/* XXX - workaround: margo_finalize() does not terminate after fork */
	if (clone_called == 0 || (clone_called == 1 && clone_pid))
		chfs_term();
#endif
}

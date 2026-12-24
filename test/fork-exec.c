/*
 * tests of fork, exec and posix_spawn with CHFS-zpoline
 *
 * usage: fork-exec dir [cgroup]
 *
 * dir is a directory in CHFS.  cgroup is a writable directory of cgroup v2
 * to test posix_spawnattr_setcgroup_np().
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <sched.h>
#include <signal.h>
#include <spawn.h>
#include <stddef.h>
#include <pthread.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <sys/time.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <linux/filter.h>
#include <linux/seccomp.h>

#if __GLIBC_PREREQ(2, 39)
#include <sys/pidfd.h>
#define HAVE_PIDFD_SPAWN
#ifndef POSIX_SPAWN_SETCGROUP
#define POSIX_SPAWN_SETCGROUP	0x100
int posix_spawnattr_setcgroup_np(posix_spawnattr_t *, int);
#endif
#endif

extern char **environ;
static const char *dir;
static int ng;

static char *
path(const char *name)
{
	static char buf[8][PATH_MAX];
	static int i;

	i = (i + 1) % 8;
	snprintf(buf[i], sizeof(buf[i]), "%s/%s", dir, name);
	return (buf[i]);
}

/* the contents of a file, newlines are replaced by spaces except the last */
static const char *
content(const char *name)
{
	static char buf[4096];
	ssize_t s = 0, r;
	int fd = open(path(name), O_RDONLY), i;

	if (fd == -1)
		return (strerror(errno));
	while (s < (ssize_t)sizeof(buf) - 1 &&
		(r = read(fd, buf + s, sizeof(buf) - 1 - s)) > 0)
		s += r;
	close(fd);
	buf[s] = '\0';
	for (i = 0; i < s; ++i)
		if (buf[i] == '\n')
			buf[i] = ' ';
	if (s > 0 && buf[s - 1] == ' ')
		buf[s - 1] = '\0';
	return (buf);
}

static long
size(const char *name)
{
	struct stat sb;

	return (stat(path(name), &sb) == 0 ? (long)sb.st_size : -errno);
}

static void
check_str(const char *name, const char *expected, const char *got)
{
	if (strcmp(expected, got) == 0)
		printf("%s: OK\n", name);
	else {
		printf("%s: NG: expected '%s', got '%s'\n", name, expected,
			got);
		++ng;
	}
	fflush(stdout);
}

static void
check_int(const char *name, long expected, long got)
{
	if (expected == got)
		printf("%s: OK\n", name);
	else {
		printf("%s: NG: expected %ld, got %ld\n", name, expected, got);
		++ng;
	}
	fflush(stdout);
}

static int
create(const char *name)
{
	return (open(path(name), O_WRONLY | O_CREAT | O_TRUNC, 0644));
}

/* returns the result of posix_spawn, and the exit status by *status */
static int
spawn_wait(const char *file, posix_spawn_file_actions_t *fa,
	posix_spawnattr_t *attr, char **argv, int *status)
{
	pid_t pid;
	int r, st;

	r = posix_spawn(&pid, file, fa, attr, argv, environ);
	*status = -1;
	if (r == 0 && waitpid(pid, &st, 0) == pid)
		*status = WIFEXITED(st) ? WEXITSTATUS(st) : -1;
	return (r);
}

static int
spawn_dup2(const char *file, int fd, char **argv, int *status)
{
	posix_spawn_file_actions_t fa;
	int r;

	posix_spawn_file_actions_init(&fa);
	posix_spawn_file_actions_adddup2(&fa, fd, 1);
	r = spawn_wait(file, &fa, NULL, argv, status);
	posix_spawn_file_actions_destroy(&fa);
	return (r);
}

static int
nfds(void)
{
	int fd, n = 0;

	for (fd = 0; fd < 1024; ++fd)
		if (fcntl(fd, F_GETFD) != -1)
			++n;
	return (n);
}

static void
xwrite(int fd, const void *buf, size_t n)
{
	if (write(fd, buf, n) != (ssize_t)n) {
		printf("write: NG: %s\n", strerror(errno));
		++ng;
	}
}

static char *echo_x[] = { "echo", "x", NULL };

/* the file position is shared with the child of _Fork */
static void
t_fork(void)
{
	char buf[100000];
	int fd = create("fork"), st;
	pid_t pid;

	memset(buf, 'x', sizeof(buf));
	pid = _Fork();
	if (pid == 0) {
		xwrite(fd, buf, sizeof(buf));
		_exit(0);
	}
	waitpid(pid, &st, 0);
	xwrite(fd, "p", 1);
	close(fd);
	check_int("_Fork shared position", sizeof(buf) + 1, size("fork"));
}

static void *
stat_thread(void *arg)
{
	struct stat sb;

	return ((void *)(long)stat(arg, &sb));
}

/* the child of fork accesses CHFS after closing all fds, or by a thread */
static void
t_fork_child(void)
{
	struct rlimit rl = { 0, 0 };
	struct stat sb;
	pthread_t t;
	void *r;
	int fd, mode, st;
	pid_t pid;
	static const char *name[] = {
		"fork, close all fds, and access",
		"fork, close_range, and access",
		"fork, and access by a new thread"
	};

	for (mode = 0; mode < 3; ++mode) {
		pid = fork();
		if (pid == 0) {
			/* no core dump of the large address space of zpoline */
			setrlimit(RLIMIT_CORE, &rl);
			if (mode == 0)
				for (fd = 3; fd < 1024; ++fd)
					close(fd);
			else if (mode == 1)
				syscall(SYS_close_range, 3, ~0U, 0);
			if (mode < 2)
				_exit(stat(path("fork"), &sb) == 0 ? 0 : 1);
			if (pthread_create(&t, NULL, stat_thread, path("fork")))
				_exit(2);
			pthread_join(t, &r);
			_exit(r == NULL ? 0 : 1);
		}
		waitpid(pid, &st, 0);
		check_int(name[mode], 0, st);
	}
}

/* the child of fork flushes stdio by exit() after the destructors */
static void
t_fork_exit_stdio(void)
{
	FILE *f = fopen(path("stdio"), "w");
	int st;
	pid_t pid;

	if (f == NULL) {
		check_str("fork, and exit with stdio buffered", "fopen", "");
		return;
	}
	fprintf(f, "parent\n");
	fflush(f);
	pid = fork();
	if (pid == 0) {
		fprintf(f, "child\n");
		exit(0);
	}
	waitpid(pid, &st, 0);
	fclose(f);
	check_int("fork, and exit with stdio buffered, status", 0, st);
	check_str("fork, and exit with stdio buffered", "parent child",
		content("stdio"));
}

/* the grandchild of fork closes all fds, and accesses CHFS by a thread */
static void
t_fork_twice(void)
{
	struct rlimit rl = { 0, 0 };
	struct stat sb;
	pthread_t t;
	void *r = NULL;
	int fd, st;
	pid_t pid, pid2;

	pid = fork();
	if (pid == 0) {
		setrlimit(RLIMIT_CORE, &rl);
		pid2 = fork();
		if (pid2 == 0) {
			for (fd = 3; fd < 1024; ++fd)
				close(fd);
			if (pthread_create(&t, NULL, stat_thread, path("fork")))
				_exit(2);
			pthread_join(t, &r);
			_exit(r == NULL && stat(path("fork"), &sb) == 0 ?
				0 : 1);
		}
		waitpid(pid2, &st, 0);
		_exit(st == 0 && stat(path("fork"), &sb) == 0 ? 0 : 3);
	}
	waitpid(pid, &st, 0);
	check_int("fork twice, close all fds, and access by a thread", 0, st);
}

static void
nop(void)
{
}

static void *
pause_thread(void *arg)
{
	pause();
	return (arg);
}

/*
 * fork by a multithreaded process after n exit handlers, executed by
 * t_fork_atexit().  It deadlocked when the exit handler of CHFS-zpoline,
 * registered at the first fork, allocated a new block of exit handlers
 * while fork() of glibc held the malloc locks.
 */
static int
fork_atexit(int n)
{
	pthread_t t;
	int st;
	pid_t pid;

	alarm(20);
	pthread_create(&t, NULL, pause_thread, NULL);
	while (n-- > 0)
		atexit(nop);
	pid = fork();
	if (pid == 0)
		_exit(0);
	if (pid == -1 || waitpid(pid, &st, 0) == -1 || st != 0)
		_exit(1);
	_exit(0);
}

/* the number of exit handlers filling a block of glibc is unknown */
static void
t_fork_atexit(void)
{
	char n[16];
	int i, st, bad = 0;
	pid_t pid;

	for (i = 0; i <= 40; ++i) {
		snprintf(n, sizeof(n), "%d", i);
		pid = fork();
		if (pid == 0) {
			execl("/proc/self/exe", "fork-exec", "--atexit", n,
				NULL);
			_exit(127);
		}
		waitpid(pid, &st, 0);
		if (st != 0)
			++bad;
	}
	check_int("fork after 0-40 exit handlers with a thread, failures", 0,
		bad);
}

static int reuse_lost;

static void *
reuse_thread(void *arg)
{
	char p[PATH_MAX];
	struct stat sb;
	int i, fd;

	/* not path(), which is not thread-safe */
	snprintf(p, sizeof(p), "%s/reuse-%ld", dir, (long)arg);
	for (i = 0; i < 3000; ++i) {
		fd = open(p, O_WRONLY | O_CREAT, 0644);
		if (fd == -1 || fstat(fd, &sb) == -1 || !S_ISREG(sb.st_mode))
			__atomic_add_fetch(&reuse_lost, 1, __ATOMIC_RELAXED);
		if (fd == -1)
			continue;
		/* half of the threads close it by close_range */
		if ((long)arg % 2)
			syscall(SYS_close_range, fd, fd, 0);
		else
			close(fd);
	}
	return (NULL);
}

/*
 * threads open and close files of CHFS concurrently.  The mapping of a
 * file descriptor was removed after closing it, when another thread opened
 * a file with the same number meanwhile, see #8.
 */
static void
t_reuse(void)
{
	pthread_t t[8];
	long i;

	for (i = 0; i < 8; ++i)
		pthread_create(&t[i], NULL, reuse_thread, (void *)i);
	for (i = 0; i < 8; ++i)
		pthread_join(t[i], NULL);
	check_int("8 threads open and close (or close_range) files, "
		"lost mappings", 0, reuse_lost);
}

static int thread_fork_fd;

static void *
thread_fork(void *arg)
{
	int st;
	pid_t pid;

	pid = fork();
	if (pid == 0)
		_exit(write(thread_fork_fd, "c", 1) == -1 && errno == EIO ?
			0 : 1);
	if (pid == -1 || waitpid(pid, &st, 0) == -1)
		st = -1;
	return ((void *)(long)st);
}

/*
 * the child of fork by a thread other than the one that initialized CHFS
 * cannot access CHFS.  write fails by EIO, and does not change the file
 * position, see #20.  fork by a new thread deadlocked, since the TLS of
 * Argobots was allocated while glibc held the malloc locks.
 */
static void
t_thread_fork_write(void)
{
	pthread_t t;
	void *st = (void *)-1L;

	thread_fork_fd = create("thread-fork");
	xwrite(thread_fork_fd, "p", 1);
	if (pthread_create(&t, NULL, thread_fork, NULL) == 0)
		pthread_join(t, &st);
	xwrite(thread_fork_fd, "p", 1);
	close(thread_fork_fd);
	check_int("write by the child of fork by a thread, EIO", 0,
		(int)(long)st);
	check_str("write by the child of fork by a thread, file", "pp",
		content("thread-fork"));
}

/* a file descriptor of CHFS beyond the first block of 1024 entries */
static void
t_high_fd(void)
{
	struct rlimit rl;
	int fd, st;
	pid_t pid;

	pid = fork();
	if (pid == 0) {
		if (getrlimit(RLIMIT_NOFILE, &rl) == 0 && rl.rlim_max > 3000) {
			rl.rlim_cur = rl.rlim_max;
			setrlimit(RLIMIT_NOFILE, &rl);
		}
		fd = create("high");
		if (fd == -1 || dup2(fd, 3000) != 3000)
			_exit(2);
		close(fd);
		xwrite(3000, "high\n", 5);
		_exit(close(3000) == 0 ? 0 : 1);
	}
	waitpid(pid, &st, 0);
	if (WIFEXITED(st) && WEXITSTATUS(st) == 2) {
		printf("file descriptor 3000: skipped\n");
		return;
	}
	check_int("dup2 to file descriptor 3000, status", 0, st);
	check_str("dup2 to file descriptor 3000", "high", content("high"));
}

/* opening a file of CHFS fails by EMFILE when no file descriptor is left */
static void
t_emfile(void)
{
	struct rlimit rl;
	int fd, st, err = 0, i;
	pid_t pid;

	pid = fork();
	if (pid == 0) {
		fd = create("emfile");
		if (fd == -1 || getrlimit(RLIMIT_NOFILE, &rl) == -1)
			_exit(255);
		rl.rlim_cur = fd + 3;
		if (setrlimit(RLIMIT_NOFILE, &rl) == -1)
			_exit(255);
		for (i = 0; i < 10; ++i)
			if (open(path("emfile"), O_RDONLY) == -1) {
				err = errno;
				break;
			}
		_exit(err == EMFILE ? 0 : 1);
	}
	waitpid(pid, &st, 0);
	check_int("open a file of CHFS with no file descriptor left, EMFILE",
		0, st);
}

/* the working directory in CHFS changed by fchdir is inherited by exec */
static void
t_fchdir_exec(void)
{
	char cwd[PATH_MAX], cwd2[3];
	int fd, out, st;
	pid_t pid;

	if (getcwd(cwd, sizeof(cwd)) == NULL) {
		check_str("fchdir to CHFS, and exec", "getcwd",
			strerror(errno));
		return;
	}
	mkdir(path("fchdir"), 0755);
	fd = create("fchdir/f");
	xwrite(fd, "f\n", 2);
	close(fd);
	out = create("fchdir.out");
	fd = open(path("fchdir"), O_RDONLY | O_DIRECTORY);
	check_int("fchdir to a directory in CHFS", 0, fchdir(fd));
	close(fd);
	errno = 0;
	check_int("getcwd in CHFS with a small buffer, ERANGE", ERANGE,
		getcwd(cwd2, 3) == NULL ? errno : 0);
	check_int("chdir to a file in CHFS, ENOTDIR", ENOTDIR,
		chdir("f") == -1 ? errno : 0);
	pid = fork();
	if (pid == 0) {
		dup2(out, 1);
		/* a failed exec, and then exec */
		execl("/nonexistent", "x", NULL);
		execl("/bin/cat", "cat", "f", NULL);
		_exit(127);
	}
	waitpid(pid, &st, 0);
	check_int("fchdir to CHFS, a failed exec, and exec, status", 0, st);
	close(out);
	check_str("fchdir to CHFS, a failed exec, and exec", "f",
		content("fchdir.out"));
	if (chdir(cwd) == -1)
		check_str("chdir back", "", strerror(errno));
}

static int child_fd;

static int
child_exec(void *arg)
{
	char *argv[] = { "echo", arg, NULL };

	dup2(child_fd, 1);
	execve("/bin/echo", argv, environ);
	_exit(127);
}

static int
child_exit(void *arg)
{
	_exit((int)(long)arg);
}

static int
clone_vfork(int (*fn)(void *), void *arg)
{
	size_t ss = 256 * 1024;
	char *stack = malloc(ss);
	pid_t pid;
	int st = -1;

	pid = clone(fn, stack + ss, CLONE_VM | CLONE_VFORK | SIGCHLD, arg);
	if (pid != -1 && waitpid(pid, &st, 0) == pid)
		st = WEXITSTATUS(st);
	free(stack);
	return (st);
}

static void
t_vfork_clone(void)
{
	pid_t pid;
	int st;

	child_fd = create("vfork");
	pid = vfork();
	if (pid == 0)
		child_exec("vfork");
	waitpid(pid, &st, 0);
	close(child_fd);
	check_str("vfork exec", "vfork", content("vfork"));

	/* clone as posix_spawn when clone3 is not available */
	child_fd = create("clone");
	check_int("clone(CLONE_VM|CLONE_VFORK) exec status", 0,
		clone_vfork(child_exec, "clone"));
	close(child_fd);
	check_str("clone(CLONE_VM|CLONE_VFORK) exec", "clone",
		content("clone"));
	check_int("clone(CLONE_VM|CLONE_VFORK) _exit(3)", 3,
		clone_vfork(child_exit, (void *)3L));
}

static void
t_system(void)
{
	int fd = create("system"), save, r;

	fflush(stdout);
	save = dup(1);
	dup2(fd, 1);
	xwrite(1, "a\n", 2);
	r = system("/bin/echo b");
	xwrite(1, "c\n", 2);
	dup2(save, 1);
	close(save);
	close(fd);
	check_int("system() status", 0, r);
	check_str("system() with stdout in CHFS", "a b c", content("system"));
}

static void
t_file_actions(void)
{
	posix_spawn_file_actions_t fa;
	int r, st;

	mkdir(path("dir"), 0755);
	posix_spawn_file_actions_init(&fa);
	posix_spawn_file_actions_addchdir_np(&fa, path("dir"));
	posix_spawn_file_actions_addopen(&fa, 1, "rel",
		O_WRONLY | O_CREAT | O_TRUNC, 0644);
	r = spawn_wait("/bin/echo", &fa, NULL, echo_x, &st);
	posix_spawn_file_actions_destroy(&fa);
	check_int("addchdir_np and addopen status", 0, r == 0 ? st : r);
	check_str("addchdir_np and addopen in CHFS", "x", content("dir/rel"));

	posix_spawn_file_actions_init(&fa);
	posix_spawn_file_actions_addopen(&fa, 0, path("nonexistent/x"),
		O_RDONLY, 0);
	r = spawn_wait("/bin/echo", &fa, NULL, echo_x, &st);
	posix_spawn_file_actions_destroy(&fa);
	check_int("addopen of a nonexistent file", ENOENT, r);

	signal(SIGCHLD, SIG_IGN);
	r = spawn_wait("/nonexistent", NULL, NULL, echo_x, &st);
	signal(SIGCHLD, SIG_DFL);
	check_int("nonexistent program with SIGCHLD ignored", ENOENT, r);
}

/* a file action may replace or close any file descriptor */
static void
t_err_fd(void)
{
	posix_spawn_file_actions_t fa;
	char p[PATH_MAX];
	struct stat sb;
	int n, r, bad = 0;

	for (n = 3; n < 40; ++n) {
		snprintf(p, sizeof(p), "/tmp/cz-test-%d-%d", getpid(), n);
		posix_spawn_file_actions_init(&fa);
		posix_spawn_file_actions_addopen(&fa, n, p,
			O_WRONLY | O_CREAT | O_TRUNC, 0644);
		posix_spawn_file_actions_addopen(&fa, 0, "/nonexistent/x",
			O_RDONLY, 0);
		r = spawn_wait("/bin/true", &fa, NULL, echo_x, &(int){ 0 });
		posix_spawn_file_actions_destroy(&fa);
		if (r != ENOENT || (stat(p, &sb) == 0 && sb.st_size > 0))
			++bad;
		unlink(p);
	}
	check_int("addopen to fd 3-39 and a failing action", 0, bad);
}

static volatile sig_atomic_t alarms;

static void
on_alarm(int sig)
{
	++alarms;
}

static void
t_signal(void)
{
	struct itimerval it = { { 0, 100 }, { 0, 100 } };
	int fd = create("signal"), i, r, st, bad = 0;

	signal(SIGALRM, on_alarm);
	setitimer(ITIMER_REAL, &it, NULL);
	for (i = 0; i < 100; ++i) {
		r = spawn_dup2("/bin/echo", fd, echo_x, &st);
		if (r != 0 || st != 0)
			++bad;
	}
	memset(&it, 0, sizeof(it));
	setitimer(ITIMER_REAL, &it, NULL);
	signal(SIGALRM, SIG_DFL);
	close(fd);
	check_int("posix_spawn with SIGALRM every 100us", 0, bad);
	check_int("posix_spawn with SIGALRM, shared position", 200,
		size("signal"));
}

static void
t_many_fds(void)
{
	static int fds[500];
	char cmd[64], *sh[] = { "bash", "-c", cmd, NULL };
	int i, n = 0, r, st;

	if (access("/bin/bash", X_OK) == -1) {
		printf("500 file descriptors: skipped, no bash\n");
		return;
	}
	for (i = 0; i < 500; ++i)
		if ((fds[n] = open(path("many"), O_WRONLY | O_CREAT, 0644))
			>= 0)
			++n;
	snprintf(cmd, sizeof(cmd), "echo last >&%d", fds[n - 1]);
	r = spawn_wait("/bin/bash", NULL, NULL, sh, &st);
	for (i = 0; i < n; ++i)
		close(fds[i]);
	check_int("500 file descriptors status", 0, r == 0 ? st : r);
	check_str("500 file descriptors", "last", content("many"));
}

/*
 * While posix_spawn is executed as fork, posix_spawn by another thread is
 * not executed as fork after the last file descriptor of CHFS is closed.
 */
static int race_stop;
static int race_ok[2], race_ng[2];

static void *
race_open(void *arg)
{
	int fd;

	while (!__atomic_load_n(&race_stop, __ATOMIC_RELAXED))
		if ((fd = open(path("race"), O_WRONLY | O_CREAT, 0644)) >= 0)
			close(fd);
	return (NULL);
}

static void *
race_spawn(void *arg)
{
	char *argv[] = { "true", NULL }, *envp[] = { NULL };
	long i = (long)arg;
	pid_t pid;
	int st;

	while (!__atomic_load_n(&race_stop, __ATOMIC_RELAXED))
		if (posix_spawn(&pid, "/bin/true", NULL, NULL, argv, envp)
			== 0 && waitpid(pid, &st, 0) == pid && st == 0)
			++race_ok[i];
		else
			++race_ng[i];
	return (NULL);
}

static void
t_race(void)
{
	pthread_t t[3];
	int i, fd;

	pthread_create(&t[0], NULL, race_open, NULL);
	pthread_create(&t[1], NULL, race_spawn, (void *)0L);
	pthread_create(&t[2], NULL, race_spawn, (void *)1L);
	sleep(3);
	__atomic_store_n(&race_stop, 1, __ATOMIC_RELAXED);
	for (i = 0; i < 3; ++i)
		pthread_join(t[i], NULL);
	check_int("posix_spawn racing with open/close, failures", 0,
		race_ng[0] + race_ng[1]);
	check_int("posix_spawn racing with open/close, spawned", 1,
		race_ok[0] > 0 && race_ok[1] > 0);
	fd = create("race");
	xwrite(fd, "ok\n", 3);
	close(fd);
	check_str("posix_spawn racing with open/close, then access", "ok",
		content("race"));
}

#ifdef HAVE_PIDFD_SPAWN
static int
pidfd_spawn_wait(const char *file, posix_spawn_file_actions_t *fa,
	posix_spawnattr_t *attr, char **argv, int *status)
{
	siginfo_t si;
	int r, pidfd;

	r = pidfd_spawn(&pidfd, file, fa, attr, argv, environ);
	*status = -1;
	if (r == 0) {
		if (waitid(P_PIDFD, pidfd, &si, WEXITED) == 0)
			*status = si.si_status;
		close(pidfd);
	}
	return (r);
}

static void
t_pidfd_spawn(const char *cgroup)
{
	posix_spawn_file_actions_t fa;
	posix_spawnattr_t attr;
	char *echo_p[] = { "echo", "pidfd", NULL };
	char *cat[] = { "cat", "/proc/self/cgroup", NULL };
	char expected[2 * PATH_MAX + 8], got[PATH_MAX] = "", *c;
	size_t len, plen;
	int fd = create("pidfd"), r, st, n, i, cfd;

	posix_spawn_file_actions_init(&fa);
	posix_spawn_file_actions_adddup2(&fa, fd, 1);
	r = pidfd_spawn_wait("/bin/echo", &fa, NULL, echo_p, &st);
	check_int("pidfd_spawn status", 0, r == 0 ? st : r);
	check_str("pidfd_spawn with stdout in CHFS", "pidfd",
		content("pidfd"));

	n = nfds();
	for (i = 0; i < 10; ++i)
		r = pidfd_spawn_wait("/nonexistent", &fa, NULL, echo_p, &st);
	check_int("pidfd_spawn of a nonexistent file", ENOENT, r);
	check_int("pidfd_spawn of a nonexistent file, pidfd leak", n, nfds());
	posix_spawn_file_actions_destroy(&fa);
	close(fd);

	if (cgroup == NULL) {
		printf("posix_spawnattr_setcgroup_np: skipped\n");
		return;
	}
	cfd = open(cgroup, O_RDONLY | O_DIRECTORY);
	posix_spawnattr_init(&attr);
	posix_spawnattr_setcgroup_np(&attr, cfd);
	posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETCGROUP);
	fd = create("cgroup");
	posix_spawn_file_actions_init(&fa);
	posix_spawn_file_actions_adddup2(&fa, fd, 1);
	r = spawn_wait("/bin/cat", &fa, &attr, cat, &st);
	check_int("posix_spawn with cgroup status", 0, r == 0 ? st : r);
	r = pidfd_spawn_wait("/bin/cat", &fa, &attr, cat, &st);
	check_int("pidfd_spawn with cgroup status", 0, r == 0 ? st : r);
	close(fd);
	/*
	 * "0::PATH 0::PATH" by posix_spawn and pidfd_spawn, where PATH is
	 * relative to the root of the cgroup namespace, and cgroup ends with
	 * it.  The expected one is made of the end of cgroup.
	 */
	strncpy(got, content("cgroup"), sizeof(got) - 1);
	if ((c = strchr(got, ' ')) != NULL)
		*c = '\0';
	len = strlen(cgroup);
	while (len > 1 && cgroup[len - 1] == '/')
		--len;
	plen = strlen(got) > 3 ? strlen(got) - 3 : 0;
	if (plen > len || strncmp(got, "0::/", 4) != 0)
		plen = len;
	snprintf(expected, sizeof(expected), "0::%.*s 0::%.*s",
		(int)plen, cgroup + len - plen, (int)plen, cgroup + len - plen);
	check_str("posix_spawn and pidfd_spawn with cgroup", expected,
		content("cgroup"));
	posix_spawn_file_actions_destroy(&fa);
	posix_spawnattr_destroy(&attr);
	close(cfd);
}
#endif

/* clone3 fails by ENOSYS, and glibc uses clone.  This must be the last. */
static void
t_clone3_enosys(void)
{
	struct sock_filter f[] = {
		BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
			offsetof(struct seccomp_data, nr)),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_clone3, 0, 1),
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | ENOSYS),
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
	};
	struct sock_fprog prog = { sizeof(f) / sizeof(f[0]), f };
	int fd, r, st;

	if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == -1 ||
		prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) == -1 ||
		syscall(__NR_clone3, NULL, 0) != -1 || errno != ENOSYS) {
		printf("clone3 by ENOSYS: skipped\n");
		return;
	}
	fd = create("clone3-enosys");
	r = spawn_dup2("/bin/echo", fd, echo_x, &st);
	close(fd);
	check_int("clone3 by ENOSYS, posix_spawn status", 0, r == 0 ? st : r);
	check_str("clone3 by ENOSYS, posix_spawn", "x",
		content("clone3-enosys"));
	r = spawn_wait("/nonexistent", NULL, NULL, echo_x, &st);
	check_int("clone3 by ENOSYS, nonexistent program", ENOENT, r);
}

int
main(int argc, char **argv)
{
	int keep;

	if (argc == 3 && strcmp(argv[1], "--atexit") == 0)
		return (fork_atexit(atoi(argv[2])));
	if (argc < 2) {
		fprintf(stderr, "usage: %s dir [cgroup]\n", argv[0]);
		return (2);
	}
	dir = argv[1];
	t_fork();
	t_fork_child();
	t_fork_exit_stdio();
	t_fork_twice();
	t_fork_atexit();
	t_reuse();
	t_thread_fork_write();
	t_high_fd();
	t_emfile();
	t_vfork_clone();
	t_system();
	/* posix_spawn is executed as fork when a file of CHFS is open */
	keep = create("keep");
	t_file_actions();
	t_err_fd();
	t_signal();
	t_many_fds();
#ifdef HAVE_PIDFD_SPAWN
	t_pidfd_spawn(argc > 2 ? argv[2] : NULL);
#else
	printf("pidfd_spawn: skipped\n");
#endif
	close(keep);
	t_race();
	keep = create("keep");
	t_clone3_enosys();
	close(keep);
	/* the last, since the working directory is changed */
	t_fchdir_exec();
	printf("done: %d NG\n", ng);
	return (ng > 0);
}

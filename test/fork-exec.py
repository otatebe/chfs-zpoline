# tests of fork, exec and posix_spawn with CHFS-zpoline
#
# usage: python3 fork-exec.py dir
#
# dir is a directory in CHFS.

import os
import signal
import subprocess
import sys
import threading

ng = 0


def path(name):
    return os.path.join(D, name)


def content(name):
    """the contents of a file, newlines are replaced by spaces"""
    with open(path(name)) as f:
        return f.read().replace("\n", " ").rstrip()


def create(name, flags=0):
    return os.open(path(name), os.O_WRONLY | os.O_CREAT | os.O_TRUNC | flags,
                   0o644)


def check(name, expected, f):
    global ng
    try:
        got = f()
    except Exception as e:
        got = "%s: %s" % (type(e).__name__, e)
    if got == expected:
        print("%s: OK" % name)
    else:
        print("%s: NG: expected %r, got %r" % (name, expected, got))
        ng += 1
    sys.stdout.flush()


def fork(f):
    """fork, and the child calls f(), which never returns to the caller"""
    pid = os.fork()
    if pid == 0:
        r = 1
        try:
            r = f() or 0
        finally:
            os._exit(r)
    return pid


def churn_while(f):
    """another thread opens, writes and closes files meanwhile"""
    stop = False

    def churn():
        i = 0
        while not stop:
            fd = create("churn%d" % (i % 4))
            os.write(fd, b"x" * 100)
            os.close(fd)
            i += 1
    t = threading.Thread(target=churn)
    t.start()
    try:
        return f()
    finally:
        stop = True
        t.join()


def fork_shared():
    fd = create("fork")
    os.write(fd, b"parent1\n")
    pid = fork(lambda: os.write(fd, b"child\n") and 0)
    os.waitpid(pid, 0)
    os.write(fd, b"parent2\n")
    os.close(fd)
    return content("fork")


def fork_exec_buffered():
    def child():
        fd = create("buffered")
        os.write(fd, b"buffered")
        os.execv("/bin/true", ["true"])
    os.waitpid(fork(child), 0)
    return content("buffered")


def fork_failed_exec():
    fd = create("failed-exec")
    def child():
        try:
            os.execv("/nonexistent", ["x"])
        except OSError:
            pass
        os.write(fd, b"c")
    os.waitpid(fork(child), 0)
    os.write(fd, b"p")
    os.close(fd)
    return content("failed-exec")


def fork_100():
    def f():
        fd = create("fork100")
        for i in range(100):
            os.waitpid(fork(lambda: os.write(fd, b"c") and 0), 0)
            os.write(fd, b"p")
        os.close(fd)
        return content("fork100") == "cp" * 100
    return churn_while(f)


def subprocess_run(close_fds):
    fd = create("subprocess")
    os.write(fd, b"a\n")
    r = subprocess.run(["/bin/echo", "b"], stdout=fd,
                       close_fds=close_fds).returncode
    os.write(fd, b"c\n")
    os.close(fd)
    return (r, content("subprocess"))


def pass_fds():
    fd = create("pass-fds")
    r = subprocess.run([sys.executable, "-c",
                        "import os; os.write(%d, b'pass')" % fd],
                       pass_fds=[fd]).returncode
    os.close(fd)
    return (r, content("pass-fds"))


def threads_subprocess():
    def th(i, res):
        fd = create("threads%d" % i)
        for k in range(50):
            subprocess.run(["/bin/echo", "x"], stdout=fd, close_fds=False)
        os.close(fd)
        res[i] = content("threads%d" % i).count("x")
    res = [0] * 4
    ts = [threading.Thread(target=th, args=(i, res)) for i in range(4)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    return res


def thread_preexec():
    res = []

    def run(kw):
        res.append(subprocess.run(["/bin/echo", "hi"], capture_output=True,
                                  **kw).stdout)
    for kw in ({}, {"preexec_fn": lambda: None}, {"close_fds": False}):
        t = threading.Thread(target=run, args=(kw,))
        t.start()
        t.join()
    return res


def addopen():
    fd = create("keep")
    pid = os.posix_spawn("/bin/echo", ["echo", "addopen"], dict(os.environ),
                         file_actions=[(os.POSIX_SPAWN_OPEN, 1,
                                        path("addopen"),
                                        os.O_WRONLY | os.O_CREAT | os.O_TRUNC,
                                        0o644)])
    st = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
    os.close(fd)
    return (st, content("addopen"))


def fork_subprocess():
    fd = create("fork-subprocess")
    def child():
        r = subprocess.run(["/bin/echo", "grandchild"], stdout=fd,
                           close_fds=False).returncode
        os.write(fd, b"child\n")
        return r
    st = os.waitstatus_to_exitcode(os.waitpid(fork(child), 0)[1])
    os.write(fd, b"parent\n")
    os.close(fd)
    return (st, content("fork-subprocess"))


def subprocess_100():
    def f():
        fd = create("subprocess100")
        for i in range(100):
            subprocess.run(["/bin/echo", "s"], stdout=fd, close_fds=False)
            os.write(fd, b"p\n")
        os.close(fd)
        return content("subprocess100") == "s p " * 99 + "s p"
    return churn_while(f)


def os_system():
    fd = create("system")
    save = os.dup(1)
    os.dup2(fd, 1)
    os.write(1, b"a\n")
    r = os.system("/bin/echo b")
    os.write(1, b"c\n")
    os.dup2(save, 1)
    os.close(save)
    os.close(fd)
    return (r, content("system"))


def nested():
    fd = create("nested")
    os.set_inheritable(fd, True)
    os.write(fd, b"p1\n")
    inner = ("import os, subprocess; os.write(%d, b'c1\\n'); "
             "subprocess.run(['/bin/echo', 'g'], stdout=%d, close_fds=False); "
             "os.write(%d, b'c2\\n')" % (fd, fd, fd))
    r = subprocess.run([sys.executable, "-c", inner],
                       close_fds=False).returncode
    os.write(fd, b"p2\n")
    os.close(fd)
    return (r, content("nested"))


def stdin_shared():
    with open(path("stdin"), "w") as f:
        f.write("l1\nl2\nl3\n")
    fd = os.open(path("stdin"), os.O_RDONLY)
    a = os.read(fd, 3)
    b = subprocess.run(["/usr/bin/head", "-n", "1"], stdin=fd,
                       close_fds=False, capture_output=True).stdout
    c = os.read(fd, 100)
    os.close(fd)
    return (a, b, c)


def chdir_chfs():
    """the working directory in CHFS is inherited by exec"""
    cwd = os.getcwd()
    with open(path("cwd"), "w") as f:
        f.write("cwd\n")
    os.chdir(D)
    try:
        r = (os.getcwd(),
             subprocess.run(["/bin/cat", "cwd"], capture_output=True).stdout,
             subprocess.run(["/bin/cat", "cwd"], capture_output=True,
                            close_fds=False).stdout,
             subprocess.run(["/bin/pwd"], capture_output=True).stdout)
    finally:
        os.chdir(cwd)
    return r


def dir_fd():
    """a file descriptor of a directory in CHFS is inherited by exec"""
    os.makedirs(path("dirfd"), exist_ok=True)
    with open(path("dirfd/f"), "w") as f:
        f.write("f\n")
    fd = os.open(path("dirfd"), os.O_RDONLY | os.O_DIRECTORY)
    os.set_inheritable(fd, True)
    child = ("import os; print(sorted(os.listdir(%d)), "
             "open(os.open('f', os.O_RDONLY, dir_fd=%d)).read().strip()); "
             "os.fchdir(%d); print(os.getcwd(), open('f').read().strip())"
             % (fd, fd, fd))
    r = subprocess.run([sys.executable, "-c", child], close_fds=False,
                       capture_output=True, text=True)
    os.close(fd)
    return (r.returncode, r.stdout)


def root_fd():
    """a file descriptor of the root directory of CHFS without LIBZPDIRS"""
    fd = os.open("/chfs", os.O_RDONLY | os.O_DIRECTORY)
    os.set_inheritable(fd, True)
    child = ("import os; os.fchdir(%d); print(os.getcwd(), %r in os.listdir())"
             % (fd, D.split("/")[2]))
    r = subprocess.run([sys.executable, "-c", child], close_fds=False,
                       capture_output=True, text=True)
    os.close(fd)
    return (r.returncode, r.stdout)


MANY_FDS = """
import os, sys, threading
def f(t):
    fds = [os.open("%s/many-%d-%d" % (sys.argv[1], t, k),
                   os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
           for k in range(60)]
    for fd in fds:
        os.write(fd, b"x")
        os.close(fd)
ts = [threading.Thread(target=f, args=(t,)) for t in range(8)]
for t in ts:
    t.start()
for t in ts:
    t.join()
"""


def threads_many_fds():
    """threads open many files at first in a new process, see #8"""
    return [subprocess.run([sys.executable, "-c", MANY_FDS, D]).returncode
            for i in range(10)]


def spawn_results():
    """results of posix_spawn compared with those without CHFS-zpoline"""
    tmp = "/tmp/cz-test-%d" % os.getpid()
    os.makedirs(tmp, exist_ok=True)
    with open(tmp + "/noexec", "w") as f:
        f.write("x")
    os.chmod(tmp + "/noexec", 0o644)
    env = {"PATH": tmp + ":/usr/bin:/bin"}
    sh = ["sh", "-c", "set -- $(cat /proc/self/stat); "
          "echo $(( $5 == $$ )) $(( $6 == $$ )); "
          "grep -E '^(SigBlk|SigIgn)' /proc/self/status"]
    cases = [
        ("enoent", lambda: os.posix_spawn("/nonexistent", ["x"], env)),
        ("eacces", lambda: os.posix_spawn(tmp + "/noexec", ["x"], env)),
        ("dir", lambda: os.posix_spawn("/tmp", ["x"], env)),
        ("spawnp-eacces", lambda: os.posix_spawnp("noexec", ["x"], env)),
        ("spawnp", lambda: os.posix_spawnp("true", ["true"], env)),
        ("dup2-ebadf", lambda: os.posix_spawn(
            "/bin/true", ["true"], env,
            file_actions=[(os.POSIX_SPAWN_DUP2, 999, 1)])),
        ("exit127", lambda: os.posix_spawn("/bin/sh", ["sh", "-c", "exit 127"],
                                           env)),
    ]
    res = []
    for n, f in cases:
        try:
            pid = f()
            st = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
            res.append("%s:status=%d" % (n, st))
        except OSError as e:
            res.append("%s:errno=%d" % (n, e.errno))
    signal.signal(signal.SIGUSR2, signal.SIG_IGN)
    for kw in ({}, {"setpgroup": 0}, {"setsid": True},
               {"setsigmask": [signal.SIGUSR1]},
               {"setsigdef": [signal.SIGUSR2]}):
        r, w = os.pipe()
        pid = os.posix_spawn("/bin/sh", sh, env,
                             file_actions=[(os.POSIX_SPAWN_DUP2, w, 1)], **kw)
        os.close(w)
        os.waitpid(pid, 0)
        res.append("%s:%s" % (",".join(kw) or "none",
                              os.read(r, 1000).decode().split()))
        os.close(r)
    signal.signal(signal.SIGUSR2, signal.SIG_DFL)
    os.unlink(tmp + "/noexec")
    os.rmdir(tmp)
    return res


def spawn_compare():
    native = subprocess.run(["env", "-u", "LD_PRELOAD", sys.executable,
                             __file__, "-native"], capture_output=True,
                            text=True).stdout.strip()
    fd = create("keep")
    try:
        r = spawn_results()
    finally:
        os.close(fd)
    return "\n".join(r) == native or "\n".join(r)


if len(sys.argv) != 2:
    print("usage: %s dir" % sys.argv[0], file=sys.stderr)
    sys.exit(2)
if sys.argv[1] == "-native":
    print("\n".join(spawn_results()))
    sys.exit(0)
D = sys.argv[1]

check("fork shared position", "parent1 child parent2", fork_shared)
check("fork and exec with buffered data", "buffered", fork_exec_buffered)
check("fork and failed exec", "cp", fork_failed_exec)
check("100 forks with another thread", True, fork_100)
check("subprocess close_fds=True (vfork)", (0, "a b c"),
      lambda: subprocess_run(True))
check("subprocess close_fds=False (posix_spawn)", (0, "a b c"),
      lambda: subprocess_run(False))
check("subprocess pass_fds", (0, "pass"), pass_fds)
check("4 threads x 50 subprocess", [50] * 4, threads_subprocess)
check("subprocess by another thread", [b"hi\n"] * 3, thread_preexec)
check("posix_spawn addopen in CHFS", (0, "addopen"), addopen)
check("subprocess in the child of fork", (0, "grandchild child parent"),
      fork_subprocess)
check("100 subprocess with another thread", True, subprocess_100)
check("os.system with stdout in CHFS", (0, "a b c"), os_system)
check("nested subprocess", (0, "p1 c1 g c2 p2"), nested)
check("stdin in CHFS", (b"l1\n", b"l2\n", b"l3\n"), stdin_shared)
check("8 threads open 60 files each in a new process, 10 times", [0] * 10,
      threads_many_fds)
check("chdir to CHFS, getcwd and exec",
      (D, b"cwd\n", b"cwd\n", (D + "\n").encode()), chdir_chfs)
check("directory fd inherited by exec",
      (0, "['f'] f\n%s f\n" % path("dirfd")), dir_fd)
if D.startswith("/chfs/"):
    check("root directory fd inherited by exec", (0, "/chfs True\n"), root_fd)
else:
    print("root directory fd with LIBZPDIRS: skipped")
check("posix_spawn errors and attributes as without CHFS-zpoline", True,
      spawn_compare)
print("done: %d NG" % ng)
sys.exit(ng > 0)

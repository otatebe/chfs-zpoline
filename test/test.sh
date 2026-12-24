#!/bin/sh
#
# tests of fork, exec and posix_spawn with CHFS-zpoline
#
# usage: sh test.sh [dir]
#
# CHFS servers are running, and the environment variables of CHFS,
# LIBZPHOOK and LIBZPDIRS are set as README.  dir is a directory to be
# created in CHFS, default cz-test-$$ in the first directory of LIBZPDIRS
# or /chfs.  The following environment variables are optional.
#
# LIBZPOLINE	path of libzpoline.so, default the directory of LIBZPHOOK
# CZ_CGROUP	writable directory of cgroup v2 to test
#		posix_spawnattr_setcgroup_np()
# CC		C compiler, default cc
# PYTHON	Python 3, default python3
# TIMEOUT	timeout of each test program in seconds, default 600

set -u

: ${LIBZPHOOK:?LIBZPHOOK is not set}
LIBZPOLINE=${LIBZPOLINE:-$(dirname $LIBZPHOOK)/libzpoline.so}
CC=${CC:-cc}
PYTHON=${PYTHON:-python3}
TIMEOUT=${TIMEOUT:-600}
if [ $# -gt 0 ]; then
	D=$1
else
	set -- ${LIBZPDIRS:-/chfs}
	D=$1/cz-test-$$
fi
SRC=$(cd $(dirname $0) && pwd)
P="env LD_PRELOAD=$LIBZPOLINE"
T=$(mktemp -d) || exit 1
trap 'rm -rf $T' 0
trap 'exit 1' 1 2 15
NG=0
SKIP=0

check() {
	if [ "X$2" = "X$3" ]; then
		echo "$1: OK"
	else
		echo "$1: NG: expected '$2', got '$3'"
		NG=$((NG + 1))
	fi
}

content() {
	$P cat "$1" | tr '\n' ' ' | sed 's/ $//'
}

# a test program, which prints "done" at the end.  A hang is a failure.
TO=
command -v timeout > /dev/null && TO="timeout $TIMEOUT"
run() {
	$TO "$@" > $T/out 2> $T/err
	cat $T/out
	if ! grep -q '^done' $T/out; then
		echo "$*: NG: aborted or timed out"
		cat $T/err
		NG=$((NG + 1))
	else
		NG=$((NG + $(grep -c ': NG' $T/out)))
	fi
	SKIP=$((SKIP + $(grep -c ': skipped' $T/out)))
}

# a new directory, not to remove an existing one
$P mkdir $D || exit 1
trap '$P rm -rf $D; rm -rf $T' 0

echo "== shell"
if [ -x /bin/bash ]; then
	$P bash -c "/bin/echo hello > $D/s1"
	check "exec with stdout in CHFS" "hello" "$(content $D/s1)"
	$P bash -c "{ /bin/echo a; echo b; /bin/printf 'c\n'; } > $D/s2"
	check "builtin and exec" "a b c" "$(content $D/s2)"
	$P bash -c "exec 3> $D/s3; echo x >&3; /bin/sh -c 'echo y >&3';
		/bin/sh -c '/bin/sh -c \"echo w >&3\"';
		/nonexistent 2> /dev/null; echo z >&3"
	check "exec 3>, nested shells and a failed exec" "x y w z" \
		"$(content $D/s3)"
	$P bash -c "{ echo a; (echo b); echo c; } > $D/s4"
	check "subshell" "a b c" "$(content $D/s4)"
	$P bash -c "{ echo in; } > $D/s5; echo out" > $T/s5
	check "stdout restored after redirection" "in out" \
		"$(content $D/s5) $(cat $T/s5)"
	$P bash -c "env -u LD_PRELOAD /bin/echo x > $D/s6" 2> /dev/null
	check "program without CHFS-zpoline fails" "1" "$?"
	(cd $T && $P bash -c "cd $D && /bin/cat s1 && /bin/pwd" > $T/s7)
	check "cd to a directory in CHFS, and exec" "hello $D" \
		"$(tr '\n' ' ' < $T/s7 | sed 's/ $//')"
	echo local > $T/l
	if [ -n "${LIBZPDIRS:-}" ]; then
		check "relative path in a local directory" "local" \
			"$(cd $T && $P /bin/cat l)"
	fi
	# without LIBZPDIRS, a relative path is local after cd to it
	check "cd to a local directory from CHFS, and exec" "local" \
		"$($P bash -c "cd $D && cd $T && /bin/cat l")"
	check "cd to a local directory, and exec twice" "local" \
		"$($P bash -c "cd $T && sh -c '/bin/cat l'")"
else
	echo "shell: skipped, no bash"
	SKIP=$((SKIP + 1))
fi

echo "== C"
if $CC -O -pthread -o $T/fork-exec $SRC/fork-exec.c; then
	run $P $T/fork-exec $D ${CZ_CGROUP:-}
else
	echo "C: NG: compile error"
	NG=$((NG + 1))
fi

echo "== Python"
if $PYTHON -c 'import sys; sys.exit(sys.version_info < (3, 9))' \
	2> /dev/null; then
	run $P $PYTHON -W ignore $SRC/fork-exec.py $D
else
	echo "Python: skipped, no python 3.9 or later"
	SKIP=$((SKIP + 1))
fi

echo "$NG NG, $SKIP skipped"
[ $NG -eq 0 ]

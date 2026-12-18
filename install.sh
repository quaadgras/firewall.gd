#!/bin/sh
set -eu

# Command firewall.gd installs, as root, and what it installs is written here
# rather than left to the reader: this is the whole of it.

usage() {
	cat >&2 <<EOF
usage: install.sh [options]

  -policy FILE   the policy to install, instead of /etc/firewall.gd/policy.json
  -enforce      refuse what the policy does not allow, instead of reporting it
  -prefix DIR   where to install, instead of /usr/local

Run it as root, from the checkout, and reboot to start the daemon. The policy
is read again every few seconds, and on SIGHUP, so an edit to it needs no
reboot: only the hook does, which is what starts the daemon.
EOF
	exit 2
}

# Where the files go, which is where a boot finds them, and only -prefix
# changes it: a PREFIX in the environment, as sudo -E or a root shell would
# carry, would install somewhere else and write that path into the hook.
PREFIX=/usr/local
CONFDIR=/etc/firewall.gd
RUNIT=/etc/runit
# A staging root, empty by default, and never appearing in what the hook says.
DESTDIR=${DESTDIR:-}

POLICY=
# An argument to the daemon, and empty when reporting, which is the default.
ENFORCE=

# A quote in a path is refused, because the hook is written with single quotes
# around it, and a quote there would end the argument early. The hook is
# sourced by stage 1, so a syntax error in it would abort the rest of the boot,
# and the machine would come up with no guard.
no_quote() {
	case "$1" in
	*\'*) echo "install.sh: $2 cannot have a quote in it" >&2; exit 1 ;;
	esac
}

while [ $# -gt 0 ]; do
	case "$1" in
	-prefix) [ $# -ge 2 ] || usage; no_quote "$2" prefix; PREFIX=$2; shift 2 ;;
	-policy) [ $# -ge 2 ] || usage; no_quote "$2" policy; POLICY=$2; shift 2 ;;
	-enforce) ENFORCE=-enforce; shift ;;
	-h | -help | --help) usage ;;
	*) echo "install.sh: unknown argument $1" >&2; usage ;;
	esac
done

# A machine that does not run runit has no stage 1 to source the hook, and a
# hook nothing sources would leave the machine up with no guard, so this is
# refused before anything is written.
if [ ! -x "$DESTDIR$RUNIT/1" ]; then
	echo "install.sh: $DESTDIR$RUNIT/1 is not there, and there is nothing to install a hook in" >&2
	echo "install.sh: this is not a runit system, or DESTDIR is wrong" >&2
	echo "install.sh: start the daemon yourself, at the point in the boot you want" >&2
	exit 1
fi

command -v go >/dev/null 2>&1 || {
	echo "install.sh: go is not installed" >&2
	exit 1
}

msg() { echo "install.sh: $@" >&2; }

# The kernel side is a BPF object that is committed, and the bindings that
# load it are generated with it, so only the Go toolchain is needed to build.
msg "building the command"
build=$(mktemp -d)
trap 'rm -rf "$build"' EXIT
go build -o "$build/firewall" ./cmd/firewall

msg "installing into $PREFIX"
mkdir -p "$DESTDIR$PREFIX/bin"
install -m 755 "$build/firewall" "$DESTDIR$PREFIX/bin/firewall"

msg "installing the configuration"
mkdir -p "$DESTDIR$CONFDIR"
if [ -n "$POLICY" ]; then
	if [ ! -r "$POLICY" ]; then
		echo "install.sh: $POLICY is not readable" >&2
		exit 1
	fi
	install -m 600 "$POLICY" "$DESTDIR$CONFDIR/policy.json"
elif [ ! -e "$DESTDIR$CONFDIR/policy.json" ]; then
	# There is no policy to install, and an empty one guards nothing, which is
	# not what anyone wants, so this is refused.
	echo "install.sh: no policy to install, and $DESTDIR$CONFDIR/policy.json is not there" >&2
	echo "install.sh: write one, or give -policy with the file to install" >&2
	exit 1
fi

# The hook starts the daemon before stage 2 does, which is the only way to
# seed the lineages of everything that is already running: a guard that
# started later would miss the first processes, and could not refuse them.
msg "installing the hook, to start the daemon before anything else"
mkdir -p "$DESTDIR$RUNIT/core-services"
cat >"$DESTDIR$RUNIT/core-services/90-firewall.sh" <<EOF
# Sourced by stage 1, which defines msg and mounts the filesystems.

# The guard has to start before anything it would guard, and it seeds a
# lineage for what is already running, which it does by reading /proc. So it
# starts here, after the filesystems, and in the background: a daemon that
# refused to start must not stop the machine booting.

if [ -x '$PREFIX/bin/firewall' ] && [ -r '$CONFDIR/policy.json' ]; then
	msg "Starting firewall.gd..."
	# What it says is worth keeping, and the machine is up for as long as it
	# runs, so it goes to a file rather than to the console.
	'$PREFIX/bin/firewall' run -policy '$CONFDIR/policy.json' $ENFORCE \
		</dev/null >>/var/log/firewall.gd.log 2>&1 &
fi
EOF
chmod 755 "$DESTDIR$RUNIT/core-services/90-firewall.sh"

msg "done. Boot to start the daemon, and to load it into the kernel."
#!/bin/sh
set -eu

# Command firewall.gd installs, as root, and what it installs is written here
# rather than left to the reader: this is the whole of it.

usage() {
	cat >&2 <<EOF
usage: install.sh [options]

  -policy FILE   the policy to install, instead of a new one for this machine
  -enforce      refuse what the policy does not allow, instead of reporting it
  -prefix DIR   where to install, instead of /usr/local

Run it as root, from the checkout, and reboot to start the daemon. The policy
is read again every few seconds, and on SIGHUP, so an edit to it needs no
reboot: only the hook does, which is what starts the daemon.

With no -policy, and no policy there yet, it installs the example in the
repository, in which ~/ is the home of each user who logs in.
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
# around it, and a quote there would end the argument early. Stage 1 sources the
# hook rather than running it, so a syntax error in it would abort the rest of
# the boot, and the machine would come up with no guard.
no_quote() {
	case "$1" in
	*\'*)
		echo "install.sh: $2 cannot have a quote in it" >&2
		exit 1
		;;
	esac
}

while [ $# -gt 0 ]; do
	case "$1" in
	-prefix)
		[ $# -ge 2 ] || usage
		no_quote "$2" prefix
		PREFIX=$2
		shift 2
		;;
	-policy)
		[ $# -ge 2 ] || usage
		no_quote "$2" policy
		POLICY=$2
		shift 2
		;;
	-enforce) ENFORCE=-enforce; shift ;;
	-h | -help | --help) usage ;;
	*) echo "install.sh: unknown argument $1" >&2; usage ;;
	esac
done

msg() { echo "install.sh: $@" >&2; }

# Everything is settled before anything is installed, so a machine that cannot
# take this is told so, and with nothing half-done to pick up after.
case $(uname -s) in
Linux) ;;
*)
	echo "install.sh: this kind of install needs Linux, with BPF" >&2
	exit 1
	;;
esac

command -v go >/dev/null 2>&1 || {
	echo "install.sh: go is not installed" >&2
	exit 1
}

# A machine that does not run runit has no stage 1 to source the hook, and a
# hook nothing sources would leave the machine up with no guard, so this is
# refused before anything is written.
if [ ! -x "$DESTDIR$RUNIT/1" ]; then
	echo "install.sh: $DESTDIR$RUNIT/1 is not there, and there is nothing to install a hook in" >&2
	echo "install.sh: this is not a runit system, or DESTDIR is wrong" >&2
	echo "install.sh: start the daemon yourself, at the point in the boot you want" >&2
	exit 1
fi

msg "building the command"
build=$(mktemp -d)
trap 'rm -rf "$build"' EXIT
go build -o "$build/firewall" ./cmd/firewall

msg "writing the configuration"
mkdir -p "$DESTDIR$CONFDIR"
if [ -n "$POLICY" ]; then
	# A policy was given, and it is installed as it is.
	if [ ! -r "$POLICY" ]; then
		echo "install.sh: $POLICY is not readable" >&2
		exit 1
	fi
	policy=$POLICY
elif [ ! -e "$DESTDIR$CONFDIR/policy.json" ]; then
	# There is no policy yet, and an empty one guards nothing, which is not what
	# anyone wants, so the example is installed. It names no user: ~/ in it is
	# the home of each user who logs in.
	msg "writing the example policy"
	policy=policy.example.json
else
	# There is already a policy, and it is not this script's to change: an upgrade
	# of the binary leaves it alone, and only checks that it still loads.
	policy=$DESTDIR$CONFDIR/policy.json
fi
"$build/firewall" check -policy "$policy" >/dev/null
if [ "$policy" != "$DESTDIR$CONFDIR/policy.json" ]; then
	install -m 600 "$policy" "$DESTDIR$CONFDIR/policy.json"
fi

msg "installing into $PREFIX"
mkdir -p "$DESTDIR$PREFIX/bin"
install -m 755 "$build/firewall" "$DESTDIR$PREFIX/bin/firewall"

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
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
  -user NAME   whose home the policy guards, instead of the one running it

Run it as root, from the checkout, and reboot to start the daemon. The policy
is read again every few seconds, and on SIGHUP, so an edit to it needs no
reboot: only the hook does, which is what starts the daemon.

With no -policy, it writes one out, from the example in the repository, with
the one it is installed for substituted for the example's.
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
# Whose home the policy guards, which is who asked for this. SUDO_USER names the
# one who ran sudo, and is the only one that says so; USER is exported by sudo,
# and says who it ran as, which is root.
USER_NAME=${SUDO_USER:-$(id -un)}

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
	-user)
		[ $# -ge 2 ] || usage
		USER_NAME=$2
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

# The policy is written for the user it is installed for, which is who asked for
# this, and not for root, whose home nobody logs in as: a policy that guards only
# root would guard nothing anyone uses.
HOME_DIR=
if [ -z "$POLICY" ] && [ ! -e "$DESTDIR$CONFDIR/policy.json" ]; then
	user=$USER_NAME
	if [ -z "$user" ]; then
		echo "install.sh: there is no user to write the policy for, so run it under sudo, or give -user" >&2
		exit 1
	fi
	# A policy that guards only root would guard nothing anyone uses, so a run as
	# root, which has no user of its own, is refused rather than guessed at.
	if [ "$(id -u "$user" 2>/dev/null)" = 0 ]; then
		echo "install.sh: $user is root, and a policy that guards only root guards nothing anyone uses" >&2
		exit 1
	fi
	home=$(getent passwd "$user" | cut -d: -f6)
	case "$home" in
	/*) ;;
	*)
		echo "install.sh: $user has no home" >&2
		exit 1
		;;
	esac
	# The substitution below is written with |, and & and \ have a meaning of their
	# own in it, so a home with one in it would write a policy that names the
	# wrong path.
	case $(printf '%s' "$home" | tr -d '\\&|') in
	"$home") ;;
	*)
		echo "install.sh: $home cannot be written into a policy" >&2
		exit 1
		;;
	esac
	HOME_DIR=$home
fi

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
	# anyone wants, so one is written for this machine.
	msg "writing the example policy, for $HOME_DIR"
	policy=$build/policy.json
	sed "s|/home/USER|$HOME_DIR|g" policy.example.json >"$policy"
else
	# There is already a policy, and it is not this script's to change: an upgrade
	# of the binary leaves it alone, and only checks that it still loads. So what
	# -user asked for is not installed, and it is worth saying so.
	if [ -n "$USER_NAME" ]; then
		msg "keeping the policy that is there, and ignoring -user"
	fi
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
#!/bin/sh
set -eu

# Commit and push the tests, and only the tests.
#
# The tests live in a private repository, quaadgras/firewall.gd-tests,
# checked out over this tree: .tests is its git directory, with the
# worktree here. The public repository ignores *_test.go and /vm/, so
# those files are invisible to git in the public tree and have to be
# committed with --git-dir=.tests. And the public repository's CI
# rsyncs the tests repository over its checkout, so the tests have to
# be pushed before the public repository, or CI runs against tests one
# commit behind.
#
# Usage: push-tests.sh [-dry-run] "commit message"
#
# It fetches first and refuses if the tests repository has commits
# that are not here, so a push never overwrites work that is not here.
# It stages everything the tests repository tracks, plus new files
# under *_test.go and vm/ (which status hides and git add ignores).
# -dry-run shows what would be committed and pushes nothing.

usage() {
	cat >&2 <<EOF
usage: push-tests.sh [-dry-run] "commit message"

Commit the changed test files in the tests repository
(quaadgras/firewall.gd-tests, checked out over this tree via .tests)
and push them. -dry-run shows what would be committed and pushes
nothing.
EOF
	exit 2
}

DRY_RUN=
case "${1:-}" in
-dry-run) DRY_RUN=1; shift ;;
-h | -help | --help) usage ;;
esac
[ $# -eq 1 ] || usage
MSG=$1

cd "$(dirname "$0")"
[ -d .tests ] || {
	echo "push-tests.sh: .tests is not there: the tests repository is not checked out over this tree" >&2
	exit 1
}

# The tests repository has no fetch refspec, so there is no
# remote-tracking branch to compare with: fetch, and refuse only if
# the remote has commits this tree does not. Being ahead is fine: a
# commit whose push failed must not wedge every later run.
git --git-dir=.tests fetch origin main >/dev/null
if ! git --git-dir=.tests merge-base --is-ancestor FETCH_HEAD HEAD; then
	echo "push-tests.sh: the tests repository has commits that are not here" >&2
	echo "push-tests.sh: pull them first, so this push does not overwrite them" >&2
	exit 1
fi

# What is changed: tracked files, and new files that status hides
# (status.showUntrackedFiles is off) and git add ignores (*_test.go
# and /vm/ are in the public repository's .gitignore).
changed=$(git --git-dir=.tests status --porcelain)
new=$(git --git-dir=.tests ls-files -o -i --exclude-standard -- '*_test.go' 'vm/')
if [ -z "$changed" ] && [ -z "$new" ]; then
	echo "push-tests.sh: no test changes to commit"
	exit 0
fi
echo "$changed"
[ -z "$new" ] || printf '?? %s\n' $new
if [ -n "$DRY_RUN" ]; then
	echo "push-tests.sh: dry run: nothing committed or pushed"
	exit 0
fi

git --git-dir=.tests add -u
if [ -n "$new" ]; then
	# shellcheck disable=SC2086 # paths in this tree have no spaces
	git --git-dir=.tests add -f -- $new
fi
git --git-dir=.tests commit -m "$MSG" >/dev/null
git --git-dir=.tests push origin main
echo "push-tests.sh: tests pushed. Push the public repository now, if it has changes."

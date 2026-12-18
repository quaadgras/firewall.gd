# firewall.gd

A firewall for files: access is decided by a process's *lineage*, the list of
executables that were exec'd on the way from init to it. `ssh` started from
your shell may read your key; `ssh` started by a test binary that `go test`
built may not, and neither may the test binary.

Lineages are tracked in the kernel with BPF. A lineage is copied at fork and
extended at exec, so it survives reparenting: a process cannot lose an
ancestor by letting it exit.

**Status: a first scaffold.** It has not yet guarded a real desktop.

## Use

    go build ./cmd/firewall

    ./firewall doctor                         # ways around the guard on this host
    ./firewall check -policy policy.json      # what in a policy does not hold here
    sudo ./firewall run -policy policy.json   # report what the policy would refuse

`run` only reports unless it is given `-enforce`, which needs a kernel booted
with `bpf` in its `lsm=` list. Without that the same checks run from tracing
hooks, which cannot refuse anything.

Start with `policy.example.json` and an empty `allow`. Each report has the
lineage that was refused, as a list of paths; a lineage that should pass is
copied into the rule's `allow`. The policy is read again every five seconds.

Changing `bpf/firewall.bpf.c` needs clang, then `go generate ./...`.

## What it does not do yet

- **Loaders and interpreters.** `ld.so ./evil`, `LD_PRELOAD` and scripts run
  foreign code inside an executable that a lineage trusts. This needs signed
  code and a check on what is mapped executable.
- **Other ways to write.** Open, create, rename and unlink are checked.
  `truncate`, `chmod`, hard links and `mmap` of an already open file are not.
- **Updates.** A file is named by its inode. After a package update, a process
  that was started before it has the old executable in its lineage and is
  refused until it is restarted. A guarded file that is replaced is guarded
  again within five seconds, not at once.
- **Its own protection.** Root can stop the daemon, and nothing guards the
  policy file or the daemon's binary but their permissions.
- **Restarts.** Lineages live as long as the daemon. One that starts late, or
  again, reads the lineages of running processes from `/proc`, which is less
  exact. It should start early in boot and stay up.
- **Filesystems** whose files report a different device than their superblock
  (btrfs subvolumes, overlayfs) are not matched.

## License

firewall.gd is under the GNU Affero General Public License, version 3 (see
`License`), with two exceptions that the kernel needs. `bpf/firewall.bpf.c`
is loaded into the kernel, which only gives its helpers to programs under a
license compatible with the GPL version 2, so that file is under GPL-2.0 or
BSD-2-Clause, at your choice. `bpf/headers` is from libbpf by way of
github.com/cilium/ebpf, under the license in that directory.

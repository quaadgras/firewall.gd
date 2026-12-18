package guard

import (
	"fmt"
	"os"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"

	"firewall.gd/internal/policy"
)

// cgroupRoot returns the root of the hierarchy of control groups that every
// process is in, which is where a program that sees every connection is
// attached. It is mounted for the daemon if the system has not mounted it.
func cgroupRoot() (string, error) {
	const system, own = "/sys/fs/cgroup", "/run/firewall.gd/cgroup"
	for _, dir := range []string{system, own} {
		var st unix.Statfs_t
		if unix.Statfs(dir, &st) == nil && st.Type == unix.CGROUP2_SUPER_MAGIC {
			return dir, nil
		}
	}
	if err := os.MkdirAll(own, 0o700); err != nil {
		return "", err
	}
	if err := unix.Mount("none", own, "cgroup2", 0, ""); err != nil {
		return "", fmt.Errorf("mounting control groups at %s: %w", own, err)
	}
	return own, nil
}

// attachDesktop has the kernel side see every connection to a socket.
func attachDesktop(prog *ebpf.Program) (link.Link, error) {
	root, err := cgroupRoot()
	if err != nil {
		return nil, err
	}
	return link.AttachCgroup(link.CgroupOptions{Path: root, Attach: ebpf.AttachCgroupUnixConnect, Program: prog})
}

// syncDesktop gives the kernel side the patterns of the sockets of the
// desktop and the lineages that connect to them.
func (g *guard) syncDesktop(patterns []string, allowed map[uint64]struct{}) error {
	if err := syncMap(g.desktopAllowedMap, allowed, func(struct{}) uint8 { return 1 }); err != nil {
		return err
	}
	// The kernel side stops at the first that is empty.
	for i := uint32(0); i < policy.MaxSocketPatterns; i++ {
		var p bpfSocketPath
		if int(i) < len(patterns) {
			for j := 0; j < len(patterns[i]) && j < len(p.Path)-1; j++ {
				p.Path[j] = int8(patterns[i][j])
			}
		}
		if err := g.desktopPatternsMap.Put(&i, &p); err != nil {
			return err
		}
	}
	return nil
}

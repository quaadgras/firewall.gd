// Package lineage names executables and hashes the chains of them that the
// kernel side of firewall.gd records for every task.
package lineage

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"
)

// MaxChain is the number of executables that the kernel keeps per lineage.
const MaxChain = 32

// ID names a file by filesystem and inode, as the kernel side sees it.
type ID struct {
	Dev uint32 // kernel encoding: major<<20 | minor
	Ino uint64
}

func (id ID) String() string {
	return fmt.Sprintf("%d:%d:%d", id.Dev>>20, id.Dev&0xfffff, id.Ino)
}

// Stat returns the ID of the file at path, following symbolic links.
func Stat(path string) (ID, error) {
	var st unix.Stat_t
	if err := unix.Stat(path, &st); err != nil {
		return ID{}, &os.PathError{Op: "stat", Path: path, Err: err}
	}
	return ID{
		Dev: unix.Major(st.Dev)<<20 | unix.Minor(st.Dev),
		Ino: st.Ino,
	}, nil
}

// Mix adds id to the hash h of a lineage. It must match mix in
// bpf/firewall.bpf.c.
func Mix(h uint64, id ID) uint64 {
	h ^= id.Ino
	h *= 0xff51afd7ed558ccd
	h ^= h >> 33
	h ^= uint64(id.Dev)
	h *= 0xc4ceb9fe1a85ec53
	h ^= h >> 33
	return h
}

// Fold returns the hash of a whole chain, oldest executable first. seed is
// the daemon's secret for this boot: without it a process cannot work out
// which files would give it the hash of a lineage that is allowed.
func Fold(seed uint64, chain []ID) uint64 {
	h := seed
	for _, id := range chain {
		h = Mix(h, id)
	}
	return h
}

// Untrusted reports why the file at path could be changed by a user other
// than root, or nil if it cannot. A lineage is only as good as the files in
// it: an executable that its user can rewrite keeps its inode, and so its
// place in every lineage that names it.
func Untrusted(path string) error {
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return err
	}
	for p := resolved; ; p = filepath.Dir(p) {
		info, err := os.Stat(p)
		if err != nil {
			return err
		}
		st := info.Sys().(*syscall.Stat_t)
		if st.Uid != 0 {
			return fmt.Errorf("%s is owned by uid %d", p, st.Uid)
		}
		// A sticky directory (/tmp) lets its users replace only their own
		// files, but they can still add to it, so it does not pass either.
		if st.Mode&0o002 != 0 {
			return fmt.Errorf("%s is writable by everyone", p)
		}
		if st.Mode&0o020 != 0 && st.Gid != 0 {
			return fmt.Errorf("%s is writable by gid %d", p, st.Gid)
		}
		if p == "/" {
			return nil
		}
	}
}

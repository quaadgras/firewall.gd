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
//
// In a lineage it can also be an identity: a number that the kernel side
// makes up for an executable that is root's, and passes on to the file that
// replaces it, so that the lineages it is in are the same after an update.
// Dev is then IdentityDev.
type ID struct {
	Dev uint32 // kernel encoding: major<<20 | minor
	Ino uint64
}

// IdentityDev is the Dev of an identity. No device has this number.
const IdentityDev = 0xffffffff

// Named reports whether id is an identity and not a file.
func (id ID) Named() bool { return id.Dev == IdentityDev }

func (id ID) String() string {
	if id.Named() {
		return fmt.Sprintf("identity:%x", id.Ino)
	}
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

// Link is one exec in a lineage: the executable, and a hash of its first
// arguments (from HashArgs) if the policy counts them for that executable, or
// else zero.
type Link struct {
	Exe  ID
	Args uint64
}

// Mix adds a link to the hash h of a lineage. It must match mix in
// bpf/firewall.bpf.c.
func Mix(h uint64, l Link) uint64 {
	h ^= l.Exe.Ino
	h *= 0xff51afd7ed558ccd
	h ^= h >> 33
	h ^= uint64(l.Exe.Dev)
	h *= 0xc4ceb9fe1a85ec53
	h ^= h >> 33
	if l.Args != 0 {
		h ^= l.Args
		h *= 0x9e3779b97f4a7c15
		h ^= h >> 33
	}
	return h
}

// Fold returns the hash of a whole chain, oldest link first. seed is the
// daemon's secret for this boot: without it a process cannot work out which
// files would give it the hash of a lineage that is allowed.
func Fold(seed uint64, chain []Link) uint64 {
	h := seed
	for _, l := range chain {
		h = Mix(h, l)
	}
	return h
}

// ArgWindow is how many bytes of a command line the kernel side looks at.
// Arguments that the policy counts have to end within it.
const ArgWindow = 256

// MaxArgs is the most arguments the policy can count for an executable.
const MaxArgs = 8

const (
	argsPrime = 0x100000001b3
	argsEnd   = 0x100
	argsCut   = 0x1ff
)

// HashArgs returns the hash of the counted arguments of a command, which do
// not include argv[0]. cut says that not all of them could be read, which
// gives one hash whatever was read, that no arguments have. key is the daemon's secret. The hash
// is never zero, and must match hash_args in bpf/firewall.bpf.c.
func HashArgs(key uint64, args []string, cut bool) uint64 {
	a := key
	for _, arg := range args {
		for i := 0; i < len(arg); i++ {
			a = (a ^ uint64(arg[i])) * argsPrime
		}
		a = (a ^ argsEnd) * argsPrime
	}
	if cut {
		a = (key ^ argsCut) * argsPrime
	}
	a ^= a >> 32
	if a == 0 {
		a = 1
	}
	return a
}

// CountedArgs returns the first n arguments after argv[0] of a command line,
// as the kernel side reads them: window is the start of the command line, at
// most ArgWindow bytes, with a zero byte after each argument, and total is
// the length of all of it. cut reports that the n arguments did not end
// within the window. HashArgs of the two results is what the kernel computed.
func CountedArgs(window []byte, total, n int) (args []string, cut bool) {
	if len(window) > ArgWindow {
		window = window[:ArgWindow]
	}
	arg := 0
	start := 0
	for i, b := range window {
		if arg > n {
			break
		}
		if b != 0 {
			continue
		}
		if arg > 0 {
			args = append(args, string(window[start:i]))
		}
		arg++
		start = i + 1
	}
	return args, arg <= n && total > len(window)
}

// EnvMax is the longest environment that the kernel side reads. A longer one
// has no hash.
const EnvMax = 128 * ArgWindow

func envFinal(x uint64) uint64 {
	x ^= x >> 32
	x *= 0xd6e8feb86659fd93
	x ^= x >> 32
	return x
}

// EnvName returns the hash of the name of an environment variable, by which
// HashEnv is told the variables to leave out. key is the daemon's secret.
func EnvName(key uint64, name string) uint64 {
	h := key
	for i := 0; i < len(name); i++ {
		h = (h ^ uint64(name[i])) * argsPrime
	}
	return envFinal(h)
}

// HashEnv returns a hash of an environment as a process is started with it,
// each variable followed by a zero byte: of its variables whatever their
// order, but for those whose EnvName is in except. A variable that is there
// twice is not the same as once. The hash is zero, which is that of no
// environment, if this one is longer than EnvMax. It must match hash_env in
// bpf/firewall.bpf.c.
func HashEnv(key uint64, env []byte, except map[uint64]struct{}) uint64 {
	if len(env) > EnvMax {
		return 0
	}
	var sum uint64
	var n uint64
	h, name, named, any := key, uint64(0), false, false
	for _, b := range env {
		if b != 0 {
			if b == '=' && !named {
				named, name = true, h
			}
			h = (h ^ uint64(b)) * argsPrime
			any = true
			continue
		}
		if any {
			if !named {
				name = h
			}
			if _, skip := except[envFinal(name)]; !skip {
				sum += envFinal(h) | 1
				n++
			}
		}
		h, named, any = key, false, false
	}
	e := envFinal(sum + n*0x9e3779b97f4a7c15)
	if e == 0 {
		e = 1
	}
	return e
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

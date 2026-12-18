// Package doctor looks for the ways a program running as the user could
// become root or read what the user types, which no file guard survives.
package doctor

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"sort"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"

	"firewall.gd/internal/guard"
)

// Level says how much a finding matters.
type Level int

const (
	OK   Level = iota
	Warn       // weakens the guard
	Fail       // defeats the guard
)

func (l Level) String() string {
	return [...]string{"ok", "WARN", "FAIL"}[l]
}

// Finding is one thing that was checked.
type Finding struct {
	Level Level
	Text  string
}

// systemDirs are where root's programs live. A user's programs should come
// after them on PATH, and nothing in them should be the user's to change.
var systemDirs = []string{"/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"}

// Run checks the host for the user that runs it.
func Run() []Finding {
	var out []Finding
	add := func(level Level, format string, args ...any) {
		out = append(out, Finding{level, fmt.Sprintf(format, args...)})
	}
	kernel(add)
	groups(add)
	devices(add)
	searchPath(add)
	programs(add)
	sshKeys(add)
	return out
}

// Print writes findings to w and reports the worst level.
func Print(w io.Writer, findings []Finding) Level {
	worst := OK
	for _, f := range findings {
		fmt.Fprintf(w, "%-4s  %s\n", f.Level, f.Text)
		worst = max(worst, f.Level)
	}
	return worst
}

type adder func(Level, string, ...any)

func kernel(add adder) {
	if lsm, err := guard.LSMActive(); err != nil {
		add(Warn, "cannot read the kernel's security modules: %v", err)
	} else if lsm {
		add(OK, "the kernel runs BPF security programs, so an access can be refused")
	} else {
		add(Warn, `the kernel was not booted with "bpf" in its lsm= list: accesses can be reported, not refused`)
	}
	if _, err := os.Stat("/sys/kernel/btf/vmlinux"); err != nil {
		add(Fail, "the kernel has no type information (/sys/kernel/btf/vmlinux), which the programs need to load")
	}
	if data, err := os.ReadFile("/sys/kernel/security/lockdown"); err == nil && strings.Contains(string(data), "[none]") {
		add(Warn, "kernel lockdown is off: root can change the running kernel, and so remove the guard")
	}
	for _, s := range []struct {
		name string
		good func(int) bool
		text string
	}{
		{"kernel/unprivileged_bpf_disabled", func(v int) bool { return v >= 1 }, "any user can load BPF programs"},
		{"kernel/yama/ptrace_scope", func(v int) bool { return v >= 1 }, "a process can take over any other of the same user with ptrace"},
		{"kernel/io_uring_disabled", func(v int) bool { return v >= 1 }, "io_uring is open to every user: it has had many privilege escalation bugs"},
		{"kernel/kptr_restrict", func(v int) bool { return v >= 1 }, "kernel addresses are shown to every user"},
		{"dev/tty/legacy_tiocsti", func(v int) bool { return v == 0 }, "a process can type into its terminal (TIOCSTI)"},
	} {
		data, err := os.ReadFile("/proc/sys/" + s.name)
		if err != nil {
			continue
		}
		var v int
		fmt.Sscan(string(data), &v)
		name := strings.ReplaceAll(s.name, "/", ".")
		if s.good(v) {
			add(OK, "%s = %d", name, v)
		} else {
			add(Warn, "%s = %d: %s", name, v, s.text)
		}
	}
}

func groups(add adder) {
	gids, err := os.Getgroups()
	if err != nil {
		return
	}
	risky := map[string]struct {
		level Level
		text  string
	}{
		"docker":  {Fail, "can start a container as root with the whole filesystem in it, without a password"},
		"lxd":     {Fail, "can start a container as root with the whole filesystem in it, without a password"},
		"disk":    {Fail, "can read and write the disks directly, past every file permission"},
		"kmem":    {Fail, "can read kernel memory"},
		"input":   {Fail, "can read every keyboard, and so every password that is typed"},
		"libvirt": {Warn, "can start virtual machines with the host's disks"},
	}
	for _, gid := range gids {
		g, err := user.LookupGroupId(fmt.Sprint(gid))
		if err != nil {
			continue
		}
		if r, ok := risky[g.Name]; ok {
			add(r.level, "member of group %s: %s", g.Name, r.text)
		}
	}
}

func devices(add adder) {
	if unix.Access("/dev/uinput", unix.W_OK) == nil {
		add(Fail, "/dev/uinput is writable: a program can type into any window, a root shell included")
	}
	for _, pattern := range []string{"/dev/input/event*", "/dev/hidraw*"} {
		matches, _ := filepath.Glob(pattern)
		var readable []string
		for _, m := range matches {
			if unix.Access(m, unix.R_OK) == nil {
				readable = append(readable, filepath.Base(m))
			}
		}
		if len(readable) > 0 {
			add(Fail, "%d of %d %s devices are readable: a program can log what is typed", len(readable), len(matches), pattern)
		}
	}
	for _, sock := range []string{"/var/run/docker.sock", "/run/podman/podman.sock"} {
		if unix.Access(sock, unix.W_OK) == nil {
			add(Fail, "%s is writable: it gives root without a password", sock)
		}
	}
	if os.Getenv("DISPLAY") != "" {
		add(Warn, "an X server is running (DISPLAY=%s): X clients can read what is typed into each other", os.Getenv("DISPLAY"))
	}
}

// writable reports whether the user that runs the check could change path
// without being root.
func writable(path string) bool {
	return os.Getuid() != 0 && unix.Access(path, unix.W_OK) == nil
}

func searchPath(add adder) {
	system := make(map[string]bool)
	for _, d := range systemDirs {
		system[d] = true
	}
	var before []string
	for _, dir := range filepath.SplitList(os.Getenv("PATH")) {
		if system[filepath.Clean(dir)] {
			break
		}
		if writable(dir) || !exists(dir) {
			before = append(before, dir)
		}
	}
	if len(before) > 0 {
		add(Fail, "PATH has %d directories the user can write before the system's: a program there named sudo is run in its place (%s)", len(before), strings.Join(before, ", "))
	} else {
		add(OK, "PATH has the system's directories before the user's")
	}
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// Capabilities that amount to root, or to reading every file.
var strongCaps = map[int]string{
	1: "dac_override", 2: "dac_read_search", 6: "setgid", 7: "setuid",
	16: "sys_module", 17: "sys_rawio", 19: "sys_ptrace", 21: "sys_admin", 39: "bpf",
}

func programs(add adder) {
	seen := make(map[string]bool)
	var setuid int
	for _, dir := range systemDirs {
		resolved, err := filepath.EvalSymlinks(dir)
		if err != nil || seen[resolved] {
			continue
		}
		seen[resolved] = true
		if writable(resolved) {
			add(Fail, "%s is writable by the user", resolved)
		}
		entries, err := os.ReadDir(resolved)
		if err != nil {
			continue
		}
		for _, e := range entries {
			path := filepath.Join(resolved, e.Name())
			info, err := e.Info()
			if err != nil || !info.Mode().IsRegular() {
				continue
			}
			st := info.Sys().(*syscall.Stat_t)
			if st.Uid != 0 {
				add(Fail, "%s is owned by uid %d, and is on root's PATH", path, st.Uid)
			} else if info.Mode().Perm()&0o002 != 0 {
				add(Fail, "%s is writable by everyone", path)
			}
			if info.Mode()&fs.ModeSetuid != 0 && st.Uid == 0 {
				setuid++
			}
			if caps := strongFileCaps(path); len(caps) > 0 && info.Mode().Perm()&0o001 != 0 {
				add(Warn, "%s runs for anyone with capabilities %s", path, strings.Join(caps, ", "))
			}
		}
	}
	add(OK, "%d programs are setuid root: each one is a way to root if it has a bug", setuid)
}

// strongFileCaps returns the strong capabilities a file is permitted.
func strongFileCaps(path string) []string {
	buf := make([]byte, 64)
	n, err := unix.Getxattr(path, "security.capability", buf)
	if err != nil || n < 12 {
		return nil
	}
	// struct vfs_cap_data: magic, then {permitted, inheritable} twice.
	permitted := uint64(binary.LittleEndian.Uint32(buf[4:]))
	if n >= 20 {
		permitted |= uint64(binary.LittleEndian.Uint32(buf[12:])) << 32
	}
	var caps []string
	for bit, name := range strongCaps {
		if permitted&(1<<bit) != 0 {
			caps = append(caps, name)
		}
	}
	sort.Strings(caps)
	return caps
}

func sshKeys(add adder) {
	home, err := os.UserHomeDir()
	if err != nil {
		return
	}
	entries, _ := os.ReadDir(filepath.Join(home, ".ssh"))
	for _, e := range entries {
		path := filepath.Join(home, ".ssh", e.Name())
		data, err := os.ReadFile(path)
		if err != nil || !bytes.HasPrefix(data, []byte("-----BEGIN OPENSSH PRIVATE KEY-----")) {
			continue
		}
		if cipher, ok := opensshCipher(data); ok && cipher == "none" {
			add(Fail, "%s is a private key with no passphrase: reading the file is having the key", path)
		} else {
			add(OK, "%s is a private key with a passphrase", path)
		}
	}
}

// opensshCipher returns the name of the cipher an OpenSSH private key is
// stored with, which is "none" for a key with no passphrase.
func opensshCipher(pem []byte) (string, bool) {
	var b64 []byte
	for _, line := range bytes.Split(pem, []byte("\n")) {
		if !bytes.HasPrefix(line, []byte("-----")) {
			b64 = append(b64, bytes.TrimSpace(line)...)
		}
	}
	raw, err := base64.StdEncoding.DecodeString(string(b64))
	const magic = "openssh-key-v1\x00"
	if err != nil || !bytes.HasPrefix(raw, []byte(magic)) {
		return "", false
	}
	raw = raw[len(magic):]
	if len(raw) < 4 {
		return "", false
	}
	n := int(binary.BigEndian.Uint32(raw))
	if n > len(raw)-4 {
		return "", false
	}
	return string(raw[4 : 4+n]), true
}

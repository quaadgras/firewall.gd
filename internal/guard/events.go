package guard

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/cilium/ebpf/ringbuf"

	"firewall.gd/internal/lineage"
)

// These match the enums in bpf/firewall.bpf.c.
const (
	eventExec    = 1
	eventAccess  = 2
	eventEnv     = 3
	eventForeign = 4
	eventDebug   = 5

	envTraced      = 5
	envNamespace   = 6
	envDescriptors = 7

	debugAttach  = 1
	debugTraceme = 2

	envReference = 1
	envReset     = 2
	envNone      = 3
	envDiffers   = 4

	accessUntracked = 1
	accessDenied    = 2
	accessMade      = 4
)

var opNames = map[uint32]string{1: "open", 2: "unlink", 3: "rename", 4: "create", 5: "connect", 6: "use", 7: "mkdir", 8: "rmdir", 9: "symlink", 10: "link", 11: "mknod", 12: "change"}

// ruleDesktop is the rule of a report that is not of a rule of the policy,
// but of a connection to a socket of the desktop.
const ruleDesktop = 0xffffffff

// rulePath is the rule of a report of a directory that leads to something
// guarded, which is not moved away or replaced.
const rulePath = 0xfffffffe

const opConnect = 5

// reportKey is what makes two reports the same, so that a program which
// reads a guarded file in a loop is reported once in a while.
type reportKey struct {
	rule, op, want uint32
	hash           uint64
	target         lineage.ID
	name           string
}

const reportEvery = 10 * time.Second

// argText is the counted arguments behind a hash of them, to show in
// reports. cut says that they did not all fit in what the kernel reads.
type argText struct {
	args []string
	cut  bool
}

// read reports what the kernel side sends until reader is closed.
func (g *guard) read(reader *ringbuf.Reader) {
	for {
		record, err := reader.Read()
		if err != nil {
			if !errors.Is(err, ringbuf.ErrClosed) {
				g.log.Error("reading events", "err", err)
			}
			return
		}
		raw := record.RawSample
		if len(raw) < 4 {
			continue
		}
		switch binary.NativeEndian.Uint32(raw) {
		case eventExec:
			var e bpfExecEvent
			if binary.Read(bytes.NewReader(raw), binary.NativeEndian, &e) == nil {
				g.onExec(&e)
			}
		case eventAccess:
			var e bpfAccessEvent
			if binary.Read(bytes.NewReader(raw), binary.NativeEndian, &e) == nil {
				g.onAccess(&e)
			}
		case eventEnv:
			var e bpfEnvEvent
			if binary.Read(bytes.NewReader(raw), binary.NativeEndian, &e) == nil {
				g.onEnv(&e)
			}
		case eventForeign:
			var e bpfForeignEvent
			if binary.Read(bytes.NewReader(raw), binary.NativeEndian, &e) == nil {
				g.onForeign(&e)
			}
		case eventDebug:
			var e bpfDebugEvent
			if binary.Read(bytes.NewReader(raw), binary.NativeEndian, &e) == nil {
				g.onDebug(&e)
			}
		}
	}
}

// onExec learns the name of an executable, and its counted arguments.
func (g *guard) onExec(e *bpfExecEvent) {
	id := lineage.ID{Dev: e.Link.Exe.Dev, Ino: e.Link.Exe.Ino}
	if e.ArgsCounted > 0 {
		window := make([]byte, min(int(e.ArgsLen), len(e.Args)))
		for i := range window {
			window[i] = byte(e.Args[i])
		}
		args, cut := lineage.CountedArgs(window, int(e.ArgsTotal), int(e.ArgsCounted))
		g.mu.Lock()
		if len(g.args) > 65536 {
			clear(g.args)
		}
		g.args[lineage.Link{Exe: id, Args: e.Link.Args}] = argText{args, cut}
		g.mu.Unlock()
	}
	given := cstring(e.Filename[:])
	file := lineage.ID{Dev: e.File.Dev, Ino: e.File.Ino}
	// The name as it was given to exec can be relative to a directory that
	// is not known here, so a name is kept only if it leads to the file.
	name := "?" + given
	for _, candidate := range []string{given, fmt.Sprintf("/proc/%d/exe", e.Pid)} {
		if !filepath.IsAbs(candidate) {
			continue
		}
		if got, err := lineage.Stat(candidate); err != nil || got != file {
			continue
		}
		if resolved, err := filepath.EvalSymlinks(candidate); err == nil {
			name = resolved
		} else if resolved, err := os.Readlink(candidate); err == nil {
			name = resolved
		}
		break
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if old, known := g.names[id]; !known || strings.HasPrefix(old, "?") {
		g.names[id] = name
	}
}

// onAccess reports an access that the policy does not allow.
// render returns a lineage as the policy would allow it: each link a path,
// or a list of a path and the arguments that are counted for it. g.mu is held.
func (g *guard) render(l *bpfLineage) []any {
	depth := int(l.Depth)
	kept := min(depth, lineage.MaxChain)
	// The lineage is reported as the policy would allow it: a path, or a
	// list of a path and the arguments that are counted for it.
	chain := make([]any, 0, kept)
	for i := depth - kept; i < depth; i++ {
		c := l.Chain[i%lineage.MaxChain]
		link := lineage.Link{Exe: lineage.ID{Dev: c.Exe.Dev, Ino: c.Exe.Ino}, Args: c.Args}
		path, ok := g.names[link.Exe]
		if !ok {
			path = "?" + link.Exe.String()
		}
		if link.Args == 0 {
			chain = append(chain, path)
			continue
		}
		with := []string{path}
		if text, ok := g.args[link]; !ok {
			with = append(with, "?")
		} else {
			with = append(with, text.args...)
			if text.cut {
				with = append(with, "…")
			}
		}
		chain = append(chain, with)
	}
	return chain
}

func (g *guard) onAccess(e *bpfAccessEvent) {
	target := lineage.ID{Dev: e.Target.Dev, Ino: e.Target.Ino}
	name := cstring(e.Name[:])
	key := reportKey{e.Rule, e.Op, e.Want, e.Lineage.Hash, target, name}

	g.mu.Lock()
	now := time.Now()
	if last, ok := g.recent[key]; ok && now.Sub(last) < reportEvery {
		g.mu.Unlock()
		return
	}
	if len(g.recent) > 4096 {
		clear(g.recent)
	}
	g.recent[key] = now

	file := name
	if path, ok := g.names[target]; ok {
		file = path
	}
	chain := g.render(&e.Lineage)
	depth := int(e.Lineage.Depth)
	rule := fmt.Sprint(e.Rule)
	if e.Rule == ruleDesktop {
		rule = "desktop"
	} else if e.Rule == rulePath {
		rule = "path"
	} else if name, ok := g.policy.RuleName(e.Rule); ok {
		rule = name
	}
	g.mu.Unlock()

	access := [...]string{"", "read", "write", "read+write"}[e.Want&3]
	verdict := "would refuse"
	if e.Flags&accessDenied != 0 {
		verdict = "refused"
	}
	if e.Rule == ruleDesktop && e.Op == opConnect {
		// It is connected, to the socket for sandboxed clients.
		verdict = strings.NewReplacer("would refuse", "would sandbox", "refused", "sandboxed").Replace(verdict)
	}
	attrs := []any{
		"rule", rule,
		"op", opNames[e.Op],
		"access", access,
		"file", file,
		"pid", e.Pid,
		"uid", e.Uid,
		"comm", cstring(e.Comm[:]),
		"lineage", chain,
	}
	switch {
	case e.Flags&accessMade != 0:
		attrs = append(attrs, "note", "the file is put in place in the program, and was not made by the program or a lineage it allows, or was written by another since")
	case e.Flags&accessUntracked != 0:
		attrs = append(attrs, "note", "the task has no lineage: it started while the daemon was starting")
	case depth > lineage.MaxChain:
		attrs = append(attrs, "note", fmt.Sprintf("the lineage has %d executables, only the last %d are kept, so it cannot be allowed", depth, lineage.MaxChain))
	case e.Lineage.Seeded > 1:
		// Every lineage begins with init, which is always read from /proc.
		attrs = append(attrs, "note", fmt.Sprintf("the first %d executables were running before the daemon and were read from /proc", e.Lineage.Seeded))
	}
	g.log.Warn(verdict, attrs...)
}

// mappedPath returns the path of the file id among those that the process
// pid has mapped, or "" if it is not found there.
func mappedPath(pid uint32, id lineage.ID) string {
	maps, err := os.ReadFile(fmt.Sprintf("/proc/%d/maps", pid))
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(maps), "\n") {
		// address perms offset dev inode path
		f := strings.Fields(line)
		if len(f) < 6 || !strings.HasPrefix(f[5], "/") {
			continue
		}
		if ino, err := strconv.ParseUint(f[4], 10, 64); err != nil || ino != id.Ino {
			continue
		}
		path := strings.Join(f[5:], " ")
		if got, err := lineage.Stat(path); err == nil && got == id {
			return path
		}
	}
	return ""
}

// onForeign reports a program of root's, or of the policy, that has mapped a
// file that is not its own as code, or been given a debugger, and learns the
// name of the file for the lineages that it is a link of from then on.
func (g *guard) onForeign(e *bpfForeignEvent) {
	id := lineage.ID{Dev: e.File.Dev, Ino: e.File.Ino}
	exe, _ := os.Readlink(fmt.Sprintf("/proc/%d/exe", e.Pid))
	if e.By != 0 {
		// The file is the debugger's executable.
		path, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", e.By))
		g.mu.Lock()
		if err == nil {
			if got, err := lineage.Stat(path); err == nil && got == id {
				g.names[id] = path
			}
		}
		if known, ok := g.names[id]; ok {
			path = known
		} else if err != nil {
			path = "?" + id.String()
		}
		g.mu.Unlock()
		g.log.Warn("debugged", "pid", e.Pid, "exe", exe, "debugger", e.By, "file", path)
		return
	}
	// The kernel side reports the file as it is about to be mapped.
	path := mappedPath(e.Pid, id)
	for i := 0; path == "" && i < 5; i++ {
		time.Sleep(10 * time.Millisecond)
		path = mappedPath(e.Pid, id)
	}
	g.mu.Lock()
	if path != "" {
		g.names[id] = path
	} else if known, ok := g.names[id]; ok {
		path = known
	} else {
		path = "?" + id.String()
	}
	g.mu.Unlock()
	g.log.Warn("foreign code", "pid", e.Pid, "exe", exe, "file", path)
}

// onDebug reports a process that tried to become the debugger of one that
// it may not, or to read or write its memory.
func (g *guard) onDebug(e *bpfDebugEvent) {
	msg := "would refuse"
	if e.Flags&accessDenied != 0 {
		msg = "refused"
	}
	op := "attach"
	if e.Op == debugTraceme {
		op = "traceme"
	}
	exe, _ := os.Readlink(fmt.Sprintf("/proc/%d/exe", e.Tracer))
	target, _ := os.Readlink(fmt.Sprintf("/proc/%d/exe", e.Target))
	g.log.Warn(msg, "rule", "debugger", "op", op, "pid", e.Tracer, "comm", cstring(e.Comm[:]), "exe", exe, "target", e.Target, "file", target)
}

// parseEnv returns the variables of an environment as /proc shows it.
func parseEnv(env []byte) map[string]string {
	vars := make(map[string]string)
	for _, v := range bytes.Split(env, []byte{0}) {
		if len(v) == 0 {
			continue
		}
		name, value, _ := bytes.Cut(v, []byte{'='})
		vars[string(name)] = string(value)
	}
	return vars
}

// onEnv reports what became of a reset point, and keeps the reference
// environment to say how another differs from it.
func (g *guard) onEnv(e *bpfEnvEvent) {
	// What the process shows of its environment now, which is what it was
	// started with unless it has written over it since.
	env, err := os.ReadFile(fmt.Sprintf("/proc/%d/environ", e.Pid))
	g.mu.Lock()
	except := g.envExcept
	g.mu.Unlock()
	same := err == nil && lineage.HashEnv(g.argsKey, env, except) == e.Hash

	id := lineage.ID{Dev: e.Link.Exe.Dev, Ino: e.Link.Exe.Ino}
	g.mu.Lock()
	exe, ok := g.names[id]
	if !ok {
		exe = "?" + id.String()
	}
	ref := g.refEnv
	if e.Kind == envReference && same {
		g.refEnv = parseEnv(env)
	}
	if e.Kind == envReference {
		g.anchored = append(g.anchored, int(e.Pid))
	}
	g.mu.Unlock()

	switch e.Kind {
	case envReference:
		// verified: the daemon reads the same environment as the kernel did.
		g.log.Info("environment reference", "pid", e.Pid, "exe", exe, "variables", len(parseEnv(env)), "source", "exec", "verified", same)
	case envReset:
		g.log.Info("reset", "pid", e.Pid, "exe", exe)
	case envNone:
		g.log.Warn("not reset: there is no reference environment yet", "pid", e.Pid, "exe", exe)
	case envTraced:
		g.log.Warn("not reset: it was started with a debugger attached", "pid", e.Pid, "exe", exe)
	case envNamespace:
		g.log.Warn("not reset: it was started in namespaces that are not the system's", "pid", e.Pid, "exe", exe)
	case envDescriptors:
		// What the descriptor is, if the process still has it.
		open, _ := os.Readlink(fmt.Sprintf("/proc/%d/fd/%d", e.Pid, e.Detail))
		g.log.Warn("not reset: it was started with a descriptor open past the first three", "pid", e.Pid, "exe", exe, "descriptor", e.Detail, "open", open)
	case envDiffers:
		attrs := []any{"pid", e.Pid, "exe", exe}
		switch {
		case e.Hash == 0:
			attrs = append(attrs, "note", "its environment is too long to read")
		case !same || ref == nil:
			attrs = append(attrs, "note", "how it differs could not be read")
		default:
			// Names only: values can be secrets.
			var added, removed, changed []string
			vars := parseEnv(env)
			skip := func(name string) bool {
				_, ok := except[lineage.EnvName(g.argsKey, name)]
				return ok
			}
			for name, value := range vars {
				if skip(name) {
					continue
				}
				if old, ok := ref[name]; !ok {
					added = append(added, name)
				} else if old != value {
					changed = append(changed, name)
				}
			}
			for name := range ref {
				if _, ok := vars[name]; !ok && !skip(name) {
					removed = append(removed, name)
				}
			}
			slices.Sort(added)
			slices.Sort(removed)
			slices.Sort(changed)
			attrs = append(attrs, "added", added, "removed", removed, "changed", changed)
			if len(added)+len(removed)+len(changed) == 0 {
				attrs = append(attrs, "note", "it has a variable more than once")
			}
		}
		g.log.Warn("not reset: the environment is not the reference", attrs...)
	}
}

func cstring(b []int8) string {
	out := make([]byte, 0, len(b))
	for _, c := range b {
		if c == 0 {
			break
		}
		out = append(out, byte(c))
	}
	return string(out)
}

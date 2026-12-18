package guard

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/cilium/ebpf/ringbuf"

	"firewall.gd/internal/lineage"
)

// These match the enums in bpf/firewall.bpf.c.
const (
	eventExec   = 1
	eventAccess = 2

	accessUntracked = 1
	accessDenied    = 2
)

var opNames = map[uint32]string{1: "open", 2: "unlink", 3: "rename", 4: "create"}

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
	depth := int(e.Lineage.Depth)
	kept := min(depth, lineage.MaxChain)
	// The lineage is reported as the policy would allow it: a path, or a
	// list of a path and the arguments that are counted for it.
	chain := make([]any, 0, kept)
	for i := depth - kept; i < depth; i++ {
		l := e.Lineage.Chain[i%lineage.MaxChain]
		link := lineage.Link{Exe: lineage.ID{Dev: l.Exe.Dev, Ino: l.Exe.Ino}, Args: l.Args}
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
	rule := fmt.Sprint(e.Rule)
	if int(e.Rule) < len(g.policy.Rules) {
		rule = g.policy.Rules[e.Rule].Name
	}
	g.mu.Unlock()

	access := [...]string{"", "read", "write", "read+write"}[e.Want&3]
	verdict := "would refuse"
	if e.Flags&accessDenied != 0 {
		verdict = "refused"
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

package guard

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"

	"firewall.gd/internal/lineage"
)

// pidfdThread is PIDFD_THREAD: the pidfd is for one thread, not a process.
const pidfdThread = unix.O_EXCL

// seedTasks gives a lineage to every task that was running before the
// programs were attached, and reports how many. The kernel side only extends
// lineages, so they have to start here.
//
// A seeded lineage is read from /proc: the executable of each ancestor as it
// is now. That is less than what the kernel records from then on (it misses
// an executable that was exec'd over, and an ancestor that has exited), which
// is the reason to start the daemon early in boot.
func (g *guard) seedTasks() (int, error) {
	done := make(map[int]bool)
	total := 0
	defer g.seedReference()
	// Tasks are started while /proc is read. One that is forked by a task
	// that has its lineage inherits it, the others are found by another pass.
	for pass := 0; pass < 4; pass++ {
		n, err := g.seedPass(done)
		if err != nil {
			return total, err
		}
		total += n
		if n == 0 {
			break
		}
	}
	return total, nil
}

type procInfo struct {
	ppid int
	link lineage.Link
	ok   bool // has an executable (kernel threads have none)
}

// procLink returns the link that a running process is: its executable, and
// its arguments if they are counted. The arguments are as the process shows
// them now, which it can have changed since it was started.
func (g *guard) procLink(pid int) (lineage.Link, error) {
	exe := fmt.Sprintf("/proc/%d/exe", pid)
	id, err := g.identify(exe)
	if err != nil {
		return lineage.Link{}, err
	}
	link := lineage.Link{Exe: id}
	var text *argText
	if n, ok := g.counted[link.Exe]; ok {
		cmdline, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
		if err != nil {
			return lineage.Link{}, err
		}
		args, cut := lineage.CountedArgs(cmdline, len(cmdline), int(n))
		link.Args = lineage.HashArgs(g.argsKey, args, cut)
		text = &argText{args, cut}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if _, known := g.names[link.Exe]; !known {
		if name, err := os.Readlink(exe); err == nil {
			g.names[link.Exe] = name
		}
	}
	if text != nil {
		g.args[link] = *text
	}
	return link, nil
}

func (g *guard) seedPass(done map[int]bool) (int, error) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return 0, err
	}
	procs := make(map[int]*procInfo)
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		info := &procInfo{}
		if info.ppid, err = parentOf(pid); err != nil {
			continue // it has exited
		}
		if info.link, err = g.procLink(pid); err == nil {
			info.ok = true
		}
		procs[pid] = info
	}

	chains := make(map[int][]lineage.Link)
	var chainOf func(pid, depth int) []lineage.Link
	chainOf = func(pid, depth int) []lineage.Link {
		if chain, ok := chains[pid]; ok {
			return chain
		}
		info := procs[pid]
		if info == nil || !info.ok || depth > 256 {
			return nil
		}
		parent := chainOf(info.ppid, depth+1)
		chain := append(parent[:len(parent):len(parent)], info.link)
		chains[pid] = chain
		return chain
	}

	seeded := 0
	for pid, info := range procs {
		if !info.ok {
			continue
		}
		chain := chainOf(pid, 0)
		if _, ok := g.anchors[lineage.Fold(g.seed, chain)]; ok {
			g.mu.Lock()
			g.anchored = append(g.anchored, pid)
			g.mu.Unlock()
		}
		tasks, err := os.ReadDir(fmt.Sprintf("/proc/%d/task", pid))
		if err != nil {
			continue
		}
		for _, t := range tasks {
			tid, err := strconv.Atoi(t.Name())
			if err != nil || done[tid] {
				continue
			}
			ok, err := g.seedTask(pid, tid, chain)
			if err != nil {
				return seeded, err
			}
			if ok {
				done[tid] = true
				seeded++
			}
		}
	}
	return seeded, nil
}

// seedTask writes chain as the lineage of one thread, unless it has one. It
// reports whether the thread has a lineage now.
func (g *guard) seedTask(pid, tid int, chain []lineage.Link) (bool, error) {
	fd, err := unix.PidfdOpen(tid, pidfdThread)
	if err != nil {
		if errors.Is(err, unix.ESRCH) {
			return false, nil
		}
		return false, fmt.Errorf("pidfd_open(%d): %w", tid, err)
	}
	defer unix.Close(fd)

	value := g.lineageOf(chain)
	key := int32(fd)
	err = g.lineages.Update(&key, &value, ebpf.UpdateNoExist)
	switch {
	case errors.Is(err, ebpf.ErrKeyExist):
		return true, nil // it was forked by a task that had one
	case errors.Is(err, unix.ESRCH), errors.Is(err, unix.ENOENT):
		return false, nil
	case err != nil:
		return false, fmt.Errorf("writing the lineage of task %d: %w", tid, err)
	}

	// An exec between reading /proc and the write was not recorded by the
	// kernel, which had nothing to add it to. Add it now.
	now, err := g.procLink(pid)
	if err == nil && now.Exe != chain[len(chain)-1].Exe {
		var current bpfLineage
		if err := g.lineages.Lookup(&key, &current); err == nil && current.Depth == value.Depth {
			value = g.lineageOf(append(chain[:len(chain):len(chain)], now))
			if err := g.lineages.Update(&key, &value, ebpf.UpdateExist); err != nil && !errors.Is(err, unix.ESRCH) && !errors.Is(err, ebpf.ErrKeyNotExist) {
				return false, fmt.Errorf("writing the lineage of task %d: %w", tid, err)
			}
		}
	}
	return true, nil
}

// seedReference takes the reference environment from a process that was
// running before the daemon and has the lineage that the policy names, if the
// kernel side has not seen one start since. It is read from /proc, where the
// process shows its environment as it is now and not as it was started with.
func (g *guard) seedReference() {
	var zero uint32
	var have uint64
	if err := g.referenceMap.Lookup(&zero, &have); err != nil || have != 0 {
		return
	}
	g.mu.Lock()
	anchored := slices.Clone(g.anchored)
	g.mu.Unlock()
	// The last that was started first: it is the one the kernel side took.
	slices.Reverse(anchored)
	for _, pid := range anchored {
		env, err := os.ReadFile(fmt.Sprintf("/proc/%d/environ", pid))
		if err != nil {
			continue
		}
		hash := lineage.HashEnv(g.argsKey, env, g.envExcept)
		if hash == 0 {
			continue
		}
		if err := g.referenceMap.Put(&zero, &hash); err != nil {
			g.log.Error("writing the reference environment", "err", err)
			return
		}
		g.mu.Lock()
		g.refEnv = parseEnv(env)
		g.mu.Unlock()
		g.log.Info("environment reference", "pid", pid, "variables", len(g.refEnv), "source", "/proc")
		return
	}
}

// lineageOf returns chain as the kernel side stores it.
func (g *guard) lineageOf(chain []lineage.Link) bpfLineage {
	value := bpfLineage{
		Hash:   lineage.Fold(g.seed, chain),
		Depth:  uint32(len(chain)),
		Seeded: uint32(len(chain)),
	}
	// What the kernel does at each exec: exempt from the first link at
	// which the lineage is one that the policy exempts.
	h := g.seed
	for i, l := range chain {
		h = lineage.Mix(h, l)
		if _, ok := g.exempt[h]; ok {
			value.Exempt = 1
		}
		if len(chain)-i > lineage.MaxChain {
			continue
		}
		value.Chain[i%lineage.MaxChain] = bpfLink{
			Exe:  bpfExeId{Ino: l.Exe.Ino, Dev: l.Exe.Dev},
			Args: l.Args,
		}
	}
	return value
}

// parentOf returns the parent of a process, from /proc/pid/stat.
func parentOf(pid int) (int, error) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0, err
	}
	// "pid (comm) state ppid ...", and comm can have spaces and brackets.
	i := bytes.LastIndexByte(data, ')')
	if i < 0 {
		return 0, fmt.Errorf("/proc/%d/stat: no command name", pid)
	}
	fields := bytes.Fields(data[i+1:])
	if len(fields) < 2 {
		return 0, fmt.Errorf("/proc/%d/stat: no parent", pid)
	}
	return strconv.Atoi(string(fields[1]))
}

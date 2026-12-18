package guard

import (
	"bytes"
	"errors"
	"fmt"
	"os"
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
	exe  lineage.ID
	ok   bool // has an executable (kernel threads have none)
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
		link := fmt.Sprintf("/proc/%d/exe", pid)
		if info.exe, err = lineage.Stat(link); err == nil {
			info.ok = true
			if name, err := os.Readlink(link); err == nil {
				g.mu.Lock()
				if _, known := g.names[info.exe]; !known {
					g.names[info.exe] = name
				}
				g.mu.Unlock()
			}
		}
		procs[pid] = info
	}

	chains := make(map[int][]lineage.ID)
	var chainOf func(pid, depth int) []lineage.ID
	chainOf = func(pid, depth int) []lineage.ID {
		if chain, ok := chains[pid]; ok {
			return chain
		}
		info := procs[pid]
		if info == nil || !info.ok || depth > 256 {
			return nil
		}
		parent := chainOf(info.ppid, depth+1)
		chain := append(parent[:len(parent):len(parent)], info.exe)
		chains[pid] = chain
		return chain
	}

	seeded := 0
	for pid, info := range procs {
		if !info.ok {
			continue
		}
		chain := chainOf(pid, 0)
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
func (g *guard) seedTask(pid, tid int, chain []lineage.ID) (bool, error) {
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
	now, err := lineage.Stat(fmt.Sprintf("/proc/%d/exe", pid))
	if err == nil && now != chain[len(chain)-1] {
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

// lineageOf returns chain as the kernel side stores it.
func (g *guard) lineageOf(chain []lineage.ID) bpfLineage {
	value := bpfLineage{
		Hash:   lineage.Fold(g.seed, chain),
		Depth:  uint32(len(chain)),
		Seeded: uint32(len(chain)),
	}
	for i, id := range chain {
		if len(chain)-i > lineage.MaxChain {
			continue
		}
		value.Chain[i%lineage.MaxChain] = bpfExeId{Ino: id.Ino, Dev: id.Dev}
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

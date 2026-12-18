// Package guard loads the kernel side of firewall.gd and keeps it in step
// with the policy file.
package guard

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"

	"firewall.gd/internal/lineage"
	"firewall.gd/internal/policy"
)

// Options says how Run guards the system.
type Options struct {
	// PolicyPath is the policy file. It is read again every few seconds and
	// on SIGHUP, because the files it names are replaced by their editors
	// and by package updates.
	PolicyPath string
	// Enforce refuses what the policy does not allow. Without it such an
	// access is only reported.
	Enforce bool
	Log     *slog.Logger
}

// LSMActive reports whether the kernel was booted with BPF in its list of
// security modules, which programs need to refuse an access.
func LSMActive() (bool, error) {
	data, err := os.ReadFile("/sys/kernel/security/lsm")
	if err != nil {
		return false, err
	}
	for _, name := range strings.Split(strings.TrimSpace(string(data)), ",") {
		if name == "bpf" {
			return true, nil
		}
	}
	return false, nil
}

type guard struct {
	opts    Options
	log     *slog.Logger
	seed    uint64 // secret for hashes of lineages
	argsKey uint64 // secret for hashes of arguments

	lineages, protected, allowed, countedMap *ebpf.Map

	// counted is the executables whose arguments are counted, as last
	// given to the kernel.
	counted map[lineage.ID]uint32

	mu     sync.Mutex
	names  map[lineage.ID]string // executables and guarded files
	args   map[lineage.Link]argText
	policy *policy.Policy  // as last loaded
	warned map[string]bool // policy warnings already logged
	recent map[reportKey]time.Time
}

// Run guards the system until ctx is done.
func Run(ctx context.Context, opts Options) error {
	g := &guard{
		opts:   opts,
		log:    opts.Log,
		names:  make(map[lineage.ID]string),
		args:   make(map[lineage.Link]argText),
		warned: make(map[string]bool),
		recent: make(map[reportKey]time.Time),
	}
	pol, err := policy.Load(opts.PolicyPath)
	if err != nil {
		return err
	}
	g.policy = pol

	lsm, err := LSMActive()
	if err != nil {
		return err
	}
	if opts.Enforce && !lsm {
		return errors.New(`cannot enforce: the kernel was not booted with "bpf" in its lsm= list (see /sys/kernel/security/lsm)`)
	}

	var secrets [16]byte
	if _, err := rand.Read(secrets[:]); err != nil {
		return err
	}
	g.seed = binary.NativeEndian.Uint64(secrets[:8])
	g.argsKey = binary.NativeEndian.Uint64(secrets[8:])

	if err := rlimit.RemoveMemlock(); err != nil {
		return fmt.Errorf("removing the locked memory limit: %w", err)
	}
	spec, err := loadBpf()
	if err != nil {
		return err
	}
	// Each hook has a program that can refuse and one that can only report.
	unused := "lsm_"
	if lsm {
		unused = "audit_"
	}
	for name := range spec.Programs {
		if strings.HasPrefix(name, unused) {
			delete(spec.Programs, name)
		}
	}
	var enforcing uint8
	if opts.Enforce {
		enforcing = 1
	}
	if err := spec.Variables["enforcing"].Set(enforcing); err != nil {
		return err
	}
	if err := spec.Variables["args_key"].Set(g.argsKey); err != nil {
		return err
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		var verr *ebpf.VerifierError
		if errors.As(err, &verr) {
			return fmt.Errorf("the kernel refused a program:\n%+v", verr)
		}
		return fmt.Errorf("loading programs: %w", err)
	}
	defer coll.Close()
	g.lineages = coll.Maps[bpfMapLineages]
	g.protected = coll.Maps[bpfMapProtected]
	g.allowed = coll.Maps[bpfMapAllowed]
	g.countedMap = coll.Maps[bpfMapCounted]

	// Lineages first: nothing is guarded until the tasks that are already
	// running have one, and the guarded files are added last of all. The
	// kernel has to know whose arguments count before it sees an exec.
	if err := g.sync(false); err != nil {
		return err
	}
	var links []link.Link
	defer func() {
		for _, l := range links {
			l.Close()
		}
	}()
	for name, prog := range coll.Programs {
		var l link.Link
		var err error
		if strings.HasPrefix(name, "lsm_") {
			l, err = link.AttachLSM(link.LSMOptions{Program: prog})
		} else {
			l, err = link.AttachTracing(link.TracingOptions{Program: prog})
		}
		if err != nil {
			return fmt.Errorf("attaching %s: %w", name, err)
		}
		links = append(links, l)
	}

	reader, err := ringbuf.NewReader(coll.Maps[bpfMapEvents])
	if err != nil {
		return err
	}
	defer reader.Close()
	go g.read(reader)

	tasks, err := g.seedTasks()
	if err != nil {
		return fmt.Errorf("giving running tasks a lineage: %w", err)
	}
	if err := g.sync(true); err != nil {
		return err
	}
	mode := "reporting"
	if opts.Enforce {
		mode = "enforcing"
	}
	g.log.Info("guarding", "mode", mode, "policy", opts.PolicyPath, "tasks", tasks)

	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	defer signal.Stop(hup)
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-hup:
		case <-tick.C:
		}
		pol, err := policy.Load(opts.PolicyPath)
		if err != nil {
			g.warn("policy not reloaded, the last one stays: " + err.Error())
		} else {
			g.mu.Lock()
			g.policy = pol
			g.mu.Unlock()
		}
		if err := g.sync(true); err != nil {
			return err
		}
	}
}

// warn logs a message the first time it is given.
func (g *guard) warn(msg string) {
	if !g.warned[msg] {
		g.warned[msg] = true
		g.log.Warn(msg)
	}
}

// sync makes the kernel's maps hold what the policy resolves to now. The
// guarded files are left out unless guarding is set.
func (g *guard) sync(guarding bool) error {
	c := g.policy.Compile(g.seed, g.argsKey)
	for _, w := range c.Warnings {
		g.warn(w)
	}
	// A lineage has the arguments that were counted when each of its
	// programs was started, so a change here is only for what starts next.
	counted := make(map[bpfExeId]uint32, len(c.Counted))
	for id, n := range c.Counted {
		counted[bpfExeId{Ino: id.Ino, Dev: id.Dev}] = n
	}
	if err := syncMap(g.countedMap, counted, func(n uint32) uint32 { return n }); err != nil {
		return fmt.Errorf("updating counted arguments: %w", err)
	}
	g.counted = c.Counted
	g.mu.Lock()
	for id, name := range c.Names {
		g.names[id] = name
	}
	g.mu.Unlock()

	// Allowed lineages go in before the files they are allowed to reach.
	allowed := make(map[bpfAllowKey]struct{}, len(c.Allowed))
	for a := range c.Allowed {
		allowed[bpfAllowKey{Hash: a.Hash, Rule: a.Rule}] = struct{}{}
	}
	if err := syncMap(g.allowed, allowed, func(struct{}) uint8 { return 1 }); err != nil {
		return fmt.Errorf("updating allowed lineages: %w", err)
	}
	if !guarding {
		return nil
	}
	protected := make(map[bpfExeId]bpfRule, len(c.Protected))
	for id, t := range c.Protected {
		protected[bpfExeId{Ino: id.Ino, Dev: id.Dev}] = bpfRule{Id: t.Rule, Mask: t.Mask}
	}
	if err := syncMap(g.protected, protected, func(r bpfRule) bpfRule { return r }); err != nil {
		return fmt.Errorf("updating guarded files: %w", err)
	}
	return nil
}

// syncMap makes m hold exactly the keys of want.
func syncMap[K comparable, W, V any](m *ebpf.Map, want map[K]W, value func(W) V) error {
	for k, w := range want {
		v := value(w)
		if err := m.Put(&k, &v); err != nil {
			return err
		}
	}
	var stale []K
	var k K
	var v V
	it := m.Iterate()
	for it.Next(&k, &v) {
		if _, ok := want[k]; !ok {
			stale = append(stale, k)
		}
	}
	if err := it.Err(); err != nil {
		return err
	}
	for _, k := range stale {
		if err := m.Delete(&k); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			return err
		}
	}
	return nil
}

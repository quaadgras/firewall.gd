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
	"maps"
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
	"golang.org/x/sys/unix"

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

	groups map[string]uint64 // a group's number, for as long as the daemon runs

	lineages, protected, allowed, countedMap, exemptMap, identityMap *ebpf.Map
	anchorsMap, resetsMap, envExceptMap, referenceMap, foreignMap    *ebpf.Map
	descriptorsMap, entries                                          *ebpf.Map

	desktopPatternsMap, desktopAllowedMap *ebpf.Map

	// anchors and envExcept are of the reference environment, as last
	// given to the kernel.
	anchors   map[uint64]struct{}
	envExcept map[uint64]struct{}

	// anchored is the processes found running with the lineage that the
	// reference environment is taken from.
	anchored []int

	// counted is the executables whose arguments are counted, as last
	// given to the kernel.
	counted map[lineage.ID]uint32
	// exempt is the hashes of exempt lineages, as last given to the kernel.
	exempt map[uint64]struct{}

	mu    sync.Mutex
	names map[lineage.ID]string // executables and guarded files
	args  map[lineage.Link]argText
	// refEnv is the reference environment, to say how another differs.
	refEnv map[string]string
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
		groups: make(map[string]uint64),
		warned: make(map[string]bool),
		recent: make(map[reportKey]time.Time),
	}
	// The switch is read before anything else, the policy included: it is
	// the way back from a policy that cannot be worked with.
	switch bootSwitch() {
	case "off":
		g.log.Warn("not guarding: switched off by firewall.gd=off on the kernel command line")
		<-ctx.Done()
		return nil
	case "report":
		if opts.Enforce {
			g.log.Warn("reporting, not enforcing: firewall.gd=report is on the kernel command line")
			opts.Enforce = false
			g.opts.Enforce = false
		}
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
	if err := spec.Variables["lineage_seed"].Set(g.seed); err != nil {
		return err
	}
	// The namespaces of the daemon are taken to be the system's: a reset
	// point has to be started in them.
	for name, file := range map[string]string{"init_mnt_ns": "/proc/self/ns/mnt", "init_user_ns": "/proc/self/ns/user"} {
		var st unix.Stat_t
		if err := unix.Stat(file, &st); err != nil {
			return fmt.Errorf("reading the namespaces of the daemon: %w", err)
		}
		if err := spec.Variables[name].Set(uint32(st.Ino)); err != nil {
			return err
		}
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
	g.entries = coll.Maps[bpfMapNames]
	g.allowed = coll.Maps[bpfMapAllowed]
	g.countedMap = coll.Maps[bpfMapCounted]
	g.exemptMap = coll.Maps[bpfMapExempt]
	g.identityMap = coll.Maps[bpfMapIdentities]
	g.anchorsMap = coll.Maps[bpfMapAnchors]
	g.resetsMap = coll.Maps[bpfMapResets]
	g.envExceptMap = coll.Maps[bpfMapEnvExcept]
	g.referenceMap = coll.Maps[bpfMapReference]
	g.foreignMap = coll.Maps[bpfMapForeign]
	g.descriptorsMap = coll.Maps[bpfMapDescriptors]
	g.desktopPatternsMap = coll.Maps[bpfMapDesktopPatterns]
	g.desktopAllowedMap = coll.Maps[bpfMapDesktopAllowed]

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
		if name == bpfProgDesktopConnect {
			l, err = attachDesktop(prog)
		} else if strings.HasPrefix(name, "lsm_") {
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

// bootSwitch returns the value of firewall.gd= on the kernel command line,
// which is set from the boot loader: "off" to not guard at all, "report" to
// report where the daemon was told to enforce. It is the last of them if
// there are several, and empty if there is none.
func bootSwitch() string {
	data, err := os.ReadFile("/proc/cmdline")
	if err != nil {
		return ""
	}
	return parseBootSwitch(string(data))
}

func parseBootSwitch(cmdline string) string {
	value := ""
	for _, field := range strings.Fields(cmdline) {
		if v, ok := strings.CutPrefix(field, "firewall.gd="); ok {
			value = v
		}
	}
	return value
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
	c := g.policy.Compile(g.seed, g.argsKey, g.identify, g.identifyGroup)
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
	// A task is exempt from when one of its programs is started, and stays
	// so: taking a lineage out of the policy is for what starts next.
	if err := syncMap(g.exemptMap, c.Exempt, func(struct{}) uint8 { return 1 }); err != nil {
		return fmt.Errorf("updating exempt lineages: %w", err)
	}
	g.exempt = c.Exempt

	// Reset points, and what their environment has to be.
	one := func(struct{}) uint8 { return 1 }
	if err := syncMap(g.envExceptMap, c.EnvExcept, one); err != nil {
		return fmt.Errorf("updating the reference environment: %w", err)
	}
	if err := syncMap(g.anchorsMap, c.Anchors, one); err != nil {
		return fmt.Errorf("updating the reference environment: %w", err)
	}
	resets := make(map[bpfLink]struct{}, len(c.Resets))
	for l := range c.Resets {
		resets[bpfLink{Exe: bpfExeId{Ino: l.Exe.Ino, Dev: l.Exe.Dev}, Args: l.Args}] = struct{}{}
	}
	if err := g.syncDesktop(c.DesktopSockets, c.DesktopAllowed); err != nil {
		return fmt.Errorf("updating the sockets of the desktop: %w", err)
	}
	var zero, any uint32
	if c.AnyDescriptors {
		any = 1
	}
	if err := g.descriptorsMap.Put(&zero, &any); err != nil {
		return fmt.Errorf("updating reset points: %w", err)
	}
	if err := syncMap(g.resetsMap, resets, one); err != nil {
		return fmt.Errorf("updating reset points: %w", err)
	}
	g.mu.Lock()
	changed := g.envExcept != nil && !maps.Equal(g.envExcept, c.EnvExcept)
	g.anchors, g.envExcept = c.Anchors, c.EnvExcept
	g.mu.Unlock()
	if changed {
		// The reference is a hash without the excepted variables, so it
		// is of another set of them now: it is taken again, from the
		// process that it was taken from.
		var zero uint32
		var none uint64
		if err := g.referenceMap.Put(&zero, &none); err != nil {
			return fmt.Errorf("updating the reference environment: %w", err)
		}
		g.seedReference()
	}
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
	// The guarded files are written as they were just resolved, and then
	// resolved again to take out what is no longer guarded. The kernel moves
	// a guard itself when a file is replaced: one resolution could put back
	// the old file and take out the new one, if the file was replaced while
	// it was made.
	files := func(c *policy.Compiled) map[bpfExeId]bpfRule {
		protected := make(map[bpfExeId]bpfRule, len(c.Protected))
		for id, t := range c.Protected {
			protected[bpfExeId{Ino: id.Ino, Dev: id.Dev}] = bpfRule{Id: t.Rule, Mask: t.Mask}
		}
		return protected
	}
	same := func(r bpfRule) bpfRule { return r }
	if err := putMap(g.protected, files(c), same); err != nil {
		return fmt.Errorf("updating guarded files: %w", err)
	}
	entries := make(map[bpfNameKey]bpfRule, len(c.Entries))
	for e, t := range c.Entries {
		k := bpfNameKey{Dir: bpfExeId{Ino: e.Dir.Ino, Dev: e.Dir.Dev}}
		for i := range len(e.Name) {
			k.Name[i] = int8(e.Name[i])
		}
		entries[k] = bpfRule{Id: t.Rule, Mask: t.Mask}
	}
	if err := syncMap(g.entries, entries, same); err != nil {
		return fmt.Errorf("updating guarded names: %w", err)
	}
	again := g.policy.Compile(g.seed, g.argsKey, g.identify, g.identifyGroup)
	if err := syncMap(g.protected, files(again), same); err != nil {
		return fmt.Errorf("updating guarded files: %w", err)
	}
	return nil
}

// identify returns what the executable at path is in a lineage: for one that
// is root's, or part of a program of the policy, the identity that the kernel
// side has for it, which is made up here if the executable has not been run
// yet. Any other file that the kernel side has an identity for, which an
// update passed on to it, is that identity too. It is a policy.Identify.
func (g *guard) identify(path string) (lineage.ID, error) {
	var st unix.Stat_t
	if err := unix.Stat(path, &st); err != nil {
		return lineage.ID{}, &os.PathError{Op: "stat", Path: path, Err: err}
	}
	file := lineage.ID{Dev: unix.Major(st.Dev)<<20 | unix.Minor(st.Dev), Ino: st.Ino}
	key := bpfExeId{Ino: file.Ino, Dev: file.Dev}
	var identity uint64
	err := g.identityMap.Lookup(&key, &identity)
	if errors.Is(err, ebpf.ErrKeyNotExist) && st.Uid != 0 && !g.policy.InProgram(path) {
		return file, nil
	}
	if errors.Is(err, ebpf.ErrKeyNotExist) {
		var fresh [8]byte
		if _, err := rand.Read(fresh[:]); err != nil {
			return lineage.ID{}, err
		}
		identity = binary.NativeEndian.Uint64(fresh[:])
		err = g.identityMap.Update(&key, &identity, ebpf.UpdateNoExist)
		if errors.Is(err, ebpf.ErrKeyExist) {
			// It was run just now, and the kernel got there first.
			err = g.identityMap.Lookup(&key, &identity)
		}
	}
	if err != nil {
		return lineage.ID{}, fmt.Errorf("identity of %s: %w", path, err)
	}
	return lineage.ID{Dev: lineage.IdentityDev, Ino: identity}, nil
}

// identifyGroup writes one number under every member's file key, so the
// kernel sees them as one executable. It is a policy.IdentifyGroup.
//
// The files arrive resolved from root's PATH and already checked to be
// root's; the re-check here guards against a file replaced in between.
// Every member is statted and checked before any is written, so a member
// that is not root's, or one that has gone, leaves the group unwritten
// rather than half of it carrying the group number.
func (g *guard) identifyGroup(name string, files []string) (lineage.ID, error) {
	number, ok := g.groups[name]
	if !ok {
		var fresh [8]byte
		if _, err := rand.Read(fresh[:]); err != nil {
			return lineage.ID{}, err
		}
		number = binary.NativeEndian.Uint64(fresh[:])
		g.groups[name] = number
	}
	keys := make([]bpfExeId, 0, len(files))
	for _, path := range files {
		var st unix.Stat_t
		if err := unix.Stat(path, &st); err != nil {
			return lineage.ID{}, &os.PathError{Op: "stat", Path: path, Err: err}
		}
		if st.Uid != 0 {
			return lineage.ID{}, fmt.Errorf("group %q: %s is not root's", name, path)
		}
		keys = append(keys, bpfExeId{Ino: st.Ino, Dev: unix.Major(st.Dev)<<20 | unix.Minor(st.Dev)})
	}
	for i, key := range keys {
		var old uint64
		err := g.identityMap.Lookup(&key, &old)
		switch {
		case err == nil && old != number:
			g.warn(fmt.Sprintf("%s is now group %q: tasks already running from it have lineages the policy no longer matches", files[i], name))
		case err != nil && !errors.Is(err, ebpf.ErrKeyNotExist):
			return lineage.ID{}, fmt.Errorf("identity of %s: %w", files[i], err)
		}
		if err := g.identityMap.Update(&key, &number, ebpf.UpdateAny); err != nil {
			return lineage.ID{}, fmt.Errorf("identity of %s: %w", files[i], err)
		}
	}
	return lineage.ID{Dev: lineage.IdentityDev, Ino: number}, nil
}

// putMap adds want to m.
func putMap[K comparable, W, V any](m *ebpf.Map, want map[K]W, value func(W) V) error {
	for k, w := range want {
		v := value(w)
		if err := m.Put(&k, &v); err != nil {
			return err
		}
	}
	return nil
}

// syncMap makes m hold exactly the keys of want.
func syncMap[K comparable, W, V any](m *ebpf.Map, want map[K]W, value func(W) V) error {
	if err := putMap(m, want, value); err != nil {
		return err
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

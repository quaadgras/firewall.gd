// Package policy reads the rules that say which lineages may touch which
// files, and turns them into what the kernel side checks.
package policy

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"firewall.gd/internal/lineage"
)

// Access bits, the same as the kernel's FMODE_READ and FMODE_WRITE.
const (
	Read  = 1
	Write = 2
)

// Policy is the whole policy file.
type Policy struct {
	Rules []Rule `json:"rules"`
}

// Rule guards some files against every lineage but the ones it allows.
type Rule struct {
	// Name is how the rule is reported.
	Name string `json:"name"`
	// Paths are the files and directories guarded. A directory guards
	// everything in it, to a depth of twelve levels.
	Paths []string `json:"paths"`
	// Guard is the kinds of access refused: "read", "write" or both.
	// Writing covers creating, renaming and removing.
	Guard []string `json:"guard"`
	// Allow lists the lineages that may pass. A lineage is the path of
	// every executable exec'd on the way from init to the process, in
	// order, as the daemon reports it for an access it would refuse.
	Allow [][]string `json:"allow"`
}

// Load reads the policy file at path.
func Load(path string) (*Policy, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	var p Policy
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if err := p.validate(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &p, nil
}

func (p *Policy) validate() error {
	if len(p.Rules) == 0 {
		return errors.New("no rules")
	}
	names := make(map[string]bool)
	for i, r := range p.Rules {
		if r.Name == "" {
			return fmt.Errorf("rule %d has no name", i+1)
		}
		if names[r.Name] {
			return fmt.Errorf("two rules are named %q", r.Name)
		}
		names[r.Name] = true
		if len(r.Paths) == 0 {
			return fmt.Errorf("rule %q has no paths", r.Name)
		}
		for _, path := range r.Paths {
			if !filepath.IsAbs(path) {
				return fmt.Errorf("rule %q: path %q is not absolute", r.Name, path)
			}
		}
		if _, err := r.mask(); err != nil {
			return fmt.Errorf("rule %q: %w", r.Name, err)
		}
		for _, chain := range r.Allow {
			if len(chain) == 0 {
				return fmt.Errorf("rule %q allows an empty lineage", r.Name)
			}
			if len(chain) > lineage.MaxChain {
				return fmt.Errorf("rule %q allows a lineage of %d executables, the most is %d", r.Name, len(chain), lineage.MaxChain)
			}
			for _, exe := range chain {
				if !filepath.IsAbs(exe) {
					return fmt.Errorf("rule %q: executable %q is not an absolute path", r.Name, exe)
				}
			}
		}
	}
	return nil
}

func (r *Rule) mask() (uint32, error) {
	var mask uint32
	for _, g := range r.Guard {
		switch g {
		case "read":
			mask |= Read
		case "write":
			mask |= Write
		default:
			return 0, fmt.Errorf("guard %q is neither \"read\" nor \"write\"", g)
		}
	}
	if mask == 0 {
		return 0, errors.New("guards nothing: guard needs \"read\", \"write\" or both")
	}
	return mask, nil
}

// Target is what guards one file or directory.
type Target struct {
	Rule uint32 // index into Policy.Rules
	Mask uint32
}

// Allowed is a lineage hash that may pass a rule.
type Allowed struct {
	Rule uint32
	Hash uint64
}

// Compiled is a policy resolved against the files that exist now.
type Compiled struct {
	Protected map[lineage.ID]Target
	Allowed   map[Allowed]struct{}
	// Names has the path of every file the policy names.
	Names map[lineage.ID]string
	// Warnings say what in the policy does not hold on this system.
	Warnings []string
}

// Compile resolves the policy's paths. seed is the daemon's secret for
// lineage hashes. A path that cannot be resolved is left out with a warning:
// a file that does not exist yet is not guarded, and a lineage with a missing
// executable allows nothing.
func (p *Policy) Compile(seed uint64) *Compiled {
	c := &Compiled{
		Protected: make(map[lineage.ID]Target),
		Allowed:   make(map[Allowed]struct{}),
		Names:     make(map[lineage.ID]string),
	}
	warn := func(format string, args ...any) {
		c.Warnings = append(c.Warnings, fmt.Sprintf(format, args...))
	}
	untrusted := make(map[string]bool)
	for i, r := range p.Rules {
		mask, _ := r.mask()
		for _, path := range r.Paths {
			id, err := lineage.Stat(path)
			if err != nil {
				warn("rule %q: %v: not guarded until it exists", r.Name, err)
				continue
			}
			if prev, ok := c.Protected[id]; ok && prev.Rule != uint32(i) {
				warn("rule %q: %s is already guarded by rule %q, which wins", r.Name, path, p.Rules[prev.Rule].Name)
				continue
			}
			c.Protected[id] = Target{Rule: uint32(i), Mask: mask}
			c.Names[id] = path
		}
	chains:
		for _, chain := range r.Allow {
			ids := make([]lineage.ID, len(chain))
			for j, exe := range chain {
				id, err := lineage.Stat(exe)
				if err != nil {
					warn("rule %q: %v: the lineage ending in %s allows nothing", r.Name, err, chain[len(chain)-1])
					continue chains
				}
				ids[j] = id
				c.Names[id] = exe
				if !untrusted[exe] {
					if err := lineage.Untrusted(exe); err != nil {
						untrusted[exe] = true
						warn("rule %q trusts %s, which a user other than root can change: %v", r.Name, exe, err)
					}
				}
			}
			c.Allowed[Allowed{Rule: uint32(i), Hash: lineage.Fold(seed, ids)}] = struct{}{}
		}
	}
	return c
}

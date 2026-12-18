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
	// Args names the executables whose first arguments are part of what
	// they are in a lineage, and how many of them: {"/usr/bin/go": 1} makes
	// "go test" and "go mod" two different links. The arguments are the
	// ones the program was started with, and have to end within the first
	// 256 bytes of its command line.
	Args  map[string]int `json:"args"`
	Rules []Rule         `json:"rules"`
}

// Exe is one link of a lineage in the policy: an executable, and the
// arguments it was started with if Policy.Args counts them. In the file it is
// a path, or a list of a path and arguments.
type Exe struct {
	Path string
	Args []string
}

func (e *Exe) UnmarshalJSON(data []byte) error {
	if err := json.Unmarshal(data, &e.Path); err == nil {
		return nil
	}
	var list []string
	if err := json.Unmarshal(data, &list); err != nil || len(list) == 0 {
		return fmt.Errorf("a link of a lineage is a path or a list of a path and arguments, not %s", data)
	}
	e.Path, e.Args = list[0], list[1:]
	return nil
}

func (e Exe) MarshalJSON() ([]byte, error) {
	if len(e.Args) == 0 {
		return json.Marshal(e.Path)
	}
	return json.Marshal(append([]string{e.Path}, e.Args...))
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
	// Allow lists the lineages that may pass. A lineage is every
	// executable exec'd on the way from init to the process, in order, as
	// the daemon reports it for an access it would refuse.
	Allow [][]Exe `json:"allow"`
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
	for exe, n := range p.Args {
		if !filepath.IsAbs(exe) {
			return fmt.Errorf("args: executable %q is not an absolute path", exe)
		}
		if n < 1 || n > lineage.MaxArgs {
			return fmt.Errorf("args: %s counts %d arguments, it can count 1 to %d", exe, n, lineage.MaxArgs)
		}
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
				if !filepath.IsAbs(exe.Path) {
					return fmt.Errorf("rule %q: executable %q is not an absolute path", r.Name, exe.Path)
				}
				n, counted := p.Args[exe.Path]
				switch {
				case len(exe.Args) > 0 && !counted:
					return fmt.Errorf("rule %q: %s is given arguments, but args does not count any for it", r.Name, exe.Path)
				case len(exe.Args) > n:
					return fmt.Errorf("rule %q: %s is given %d arguments, and args counts %d", r.Name, exe.Path, len(exe.Args), n)
				}
				size := 0
				for _, arg := range exe.Args {
					if strings.ContainsRune(arg, 0) {
						return fmt.Errorf("rule %q: an argument of %s has a zero byte", r.Name, exe.Path)
					}
					size += len(arg) + 1
				}
				if size >= lineage.ArgWindow {
					return fmt.Errorf("rule %q: the arguments of %s are %d bytes, which is past what is read of a command line", r.Name, exe.Path, size)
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
	// Counted has the executables whose arguments are counted, and how many.
	Counted map[lineage.ID]uint32
	// Names has the path of every file the policy names.
	Names map[lineage.ID]string
	// Warnings say what in the policy does not hold on this system.
	Warnings []string
}

// Compile resolves the policy's paths. seed and argsKey are the daemon's
// secrets for hashes of lineages and of arguments. A path that cannot be resolved is left out with a warning:
// a file that does not exist yet is not guarded, and a lineage with a missing
// executable allows nothing.
func (p *Policy) Compile(seed, argsKey uint64) *Compiled {
	c := &Compiled{
		Protected: make(map[lineage.ID]Target),
		Allowed:   make(map[Allowed]struct{}),
		Counted:   make(map[lineage.ID]uint32),
		Names:     make(map[lineage.ID]string),
	}
	warn := func(format string, args ...any) {
		c.Warnings = append(c.Warnings, fmt.Sprintf(format, args...))
	}
	for exe, n := range p.Args {
		id, err := lineage.Stat(exe)
		if err != nil {
			warn("args: %v: its arguments are not counted until it exists", err)
			continue
		}
		// Two names for one file: the kernel side can count only one way.
		c.Counted[id] = max(c.Counted[id], uint32(n))
		c.Names[id] = exe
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
			links := make([]lineage.Link, len(chain))
			for j, exe := range chain {
				id, err := lineage.Stat(exe.Path)
				if err != nil {
					warn("rule %q: %v: the lineage ending in %s allows nothing", r.Name, err, chain[len(chain)-1].Path)
					continue chains
				}
				links[j].Exe = id
				if _, counted := c.Counted[id]; counted {
					links[j].Args = lineage.HashArgs(argsKey, exe.Args, false)
				} else if len(exe.Args) > 0 {
					// validate saw args count it, and since then it is gone.
					warn("rule %q: the arguments of %s are not counted: the lineage allows nothing", r.Name, exe.Path)
					continue chains
				}
				c.Names[id] = exe.Path
				if !untrusted[exe.Path] {
					if err := lineage.Untrusted(exe.Path); err != nil {
						untrusted[exe.Path] = true
						warn("rule %q trusts %s, which a user other than root can change: %v", r.Name, exe.Path, err)
					}
				}
			}
			c.Allowed[Allowed{Rule: uint32(i), Hash: lineage.Fold(seed, links)}] = struct{}{}
		}
	}
	return c
}

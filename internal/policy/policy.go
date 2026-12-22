// Package policy reads the rules that say which lineages may touch which
// files, and turns them into what the kernel side checks.
package policy

import (
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"firewall.gd/internal/lineage"
)

// Access bits, the same as the kernel's FMODE_READ and FMODE_WRITE.
const (
	Read  = 1
	Write = 2
	// Pin is in the mask of a name that leads to something guarded: the
	// name is not made, removed, moved or replaced.
	Pin = 4
	// Self is in the mask of what a program guards: the program may write
	// it, as an update does.
	Self = 8
)

// Policy is the whole policy file.
//
// A path that starts with "~/", in a rule, a program or a lineage, is in the
// home of each user who logs in: each one whose uid is 1000 or more, other
// than nobody, and who has a home. A rule or program with a path in one is a
// rule or program for each of those users, with the paths and lineages of
// that user's home. Elsewhere, a lineage that names one is a lineage for each:
// a rule on the system's files allows each user's. Root's home is named as it
// is, /root.
type Policy struct {
	// Args names the executables whose first arguments are part of what
	// they are in a lineage, and how many of them: {"/usr/bin/go": 1} makes
	// "go test" and "go mod" two different links. The arguments are the
	// ones the program was started with, and have to end within the first
	// 256 bytes of its command line.
	Args map[string]int `json:"args"`
	// Groups names sets of root's executables that are one link in a lineage:
	// what any member is, everywhere, is its group. Members are bare names,
	// looked up on the PATH of the process that compiles the policy (root's
	// for the daemon); only root's files are members. A chain element or args
	// key without a leading "/" names a group if one has that name, and
	// otherwise a bare name looked up on root's PATH. An absolute path to a
	// member's file elsewhere means the group.
	Groups map[string][]string `json:"groups"`
	// Exempt lists lineages that no rule applies to, nor to anything they
	// start: a way in to repair a policy that refuses too much, such as a
	// login on the console. Everything run from one is trusted with all
	// that is guarded.
	Exempt [][]Exe `json:"exempt"`
	// Reset lists executables that begin a lineage of their own when they
	// are started with the environment that Environment describes, so that
	// rules can be written from them on, whatever started them: a terminal
	// is a terminal however it was opened. Without an Environment there
	// are no resets.
	Reset []Exe `json:"reset"`
	// Environment says what the environment of a reset point has to be.
	Environment *Environment `json:"environment"`
	Rules       []Rule       `json:"rules"`
	// Programs are executables that are not root's, which the policy
	// trusts as if they were: they are written by nothing but themselves
	// and the lineages that may install them.
	Programs []Program `json:"programs"`
	// Desktop keeps what a compositor gives only to some of its clients,
	// such as typing as a keyboard and seeing the screen, from programs
	// that are not of the desktop.
	Desktop *Desktop `json:"desktop"`

	// notes are said of the policy when it is compiled: what "~/" came to.
	notes []string
}

// PasswdFile is where the users whose homes "~/" stands for are read from.
var PasswdFile = "/etc/passwd"

// Home is the home of a user who logs in.
type Home struct {
	User, Dir string
}

// Homes returns the homes that "~/" stands for, read from PasswdFile. A
// system with no such file has no users who log in.
func Homes() ([]Home, error) {
	data, err := os.ReadFile(PasswdFile)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var homes []Home
	for _, line := range strings.Split(string(data), "\n") {
		// name:password:uid:gid:gecos:home:shell
		f := strings.Split(line, ":")
		if len(f) < 7 {
			continue
		}
		uid, err := strconv.Atoi(f[2])
		if err != nil || uid < 1000 || uid == 65534 {
			continue
		}
		dir := filepath.Clean(f[5])
		if !filepath.IsAbs(dir) || dir == "/" {
			continue
		}
		if info, err := os.Stat(dir); err != nil || !info.IsDir() {
			continue
		}
		homes = append(homes, Home{User: f[0], Dir: dir})
	}
	return homes, nil
}

// inHome reports whether path is in the home that "~/" stands for.
func inHome(path string) bool {
	return path == "~" || strings.HasPrefix(path, "~/")
}

// isPath reports whether path names a file, absolutely or in a home.
func isPath(path string) bool {
	return filepath.IsAbs(path) || inHome(path)
}

// ofHome returns path with "~" made the home dir.
func ofHome(path, dir string) string {
	if inHome(path) {
		return dir + path[1:]
	}
	return path
}

// chainInHome reports whether a lineage names a home.
func chainInHome(chain []Exe) bool {
	return slices.ContainsFunc(chain, func(exe Exe) bool { return inHome(exe.Path) })
}

func chainOfHome(chain []Exe, dir string) []Exe {
	out := make([]Exe, len(chain))
	for i, exe := range chain {
		out[i] = Exe{Path: ofHome(exe.Path, dir), Args: exe.Args}
	}
	return out
}

// chainsOfHomes returns the lineages, each that names a home once for each
// of homes.
func chainsOfHomes(chains [][]Exe, homes []Home) [][]Exe {
	var out [][]Exe
	for _, chain := range chains {
		if !chainInHome(chain) {
			out = append(out, chain)
			continue
		}
		for _, h := range homes {
			out = append(out, chainOfHome(chain, h.Dir))
		}
	}
	return out
}

// inHomes returns the paths, and the lineages, with "~" made dir.
func inHomes(paths []string, chains [][]Exe, dir string) ([]string, [][]Exe) {
	ps := make([]string, len(paths))
	for i, path := range paths {
		ps[i] = ofHome(path, dir)
	}
	cs := make([][]Exe, len(chains))
	for i, chain := range chains {
		cs[i] = chainOfHome(chain, dir)
	}
	return ps, cs
}

// namesHome reports whether paths or chains name a home.
func namesHome(paths []string, chains [][]Exe) bool {
	return slices.ContainsFunc(paths, inHome) || slices.ContainsFunc(chains, chainInHome)
}

// namesHomes reports whether anything in the policy is in "~/".
func (p *Policy) namesHomes() bool {
	for exe := range p.Args {
		if inHome(exe) {
			return true
		}
	}
	for _, r := range p.Rules {
		if namesHome(r.Paths, r.Allow) {
			return true
		}
	}
	for _, prog := range p.Programs {
		if namesHome(prog.Paths, prog.Allow) {
			return true
		}
	}
	if slices.ContainsFunc(p.Exempt, chainInHome) || slices.ContainsFunc(p.Reset, func(e Exe) bool { return inHome(e.Path) }) {
		return true
	}
	return p.Desktop != nil && slices.ContainsFunc(p.Desktop.Allow, chainInHome)
}

// expand makes what names "~/" a rule, program or lineage of each home. A
// rule with paths in a home is one of each home, whose lineages are of that
// home too, so what one user's program may do is to that user's files. A rule
// whose paths are not in a home is one rule, with a lineage of each home for
// each lineage that names one.
func (p *Policy) expand(homes []Home) {
	args := make(map[string]int, len(p.Args))
	for exe, n := range p.Args {
		if !inHome(exe) {
			args[exe] = max(args[exe], n)
			continue
		}
		for _, h := range homes {
			path := ofHome(exe, h.Dir)
			args[path] = max(args[path], n)
		}
	}
	p.Args = args
	var rules []Rule
	for _, r := range p.Rules {
		if !slices.ContainsFunc(r.Paths, inHome) {
			r.Allow = chainsOfHomes(r.Allow, homes)
			rules = append(rules, r)
			continue
		}
		if len(homes) == 0 {
			p.notes = append(p.notes, fmt.Sprintf("rule %q is of the homes of users, and there are none: it guards nothing", r.Name))
		}
		for _, h := range homes {
			c := r
			c.Paths, c.Allow = inHomes(r.Paths, r.Allow, h.Dir)
			rules = append(rules, c)
		}
	}
	p.Rules = rules
	var programs []Program
	for _, prog := range p.Programs {
		if !slices.ContainsFunc(prog.Paths, inHome) {
			prog.Allow = chainsOfHomes(prog.Allow, homes)
			programs = append(programs, prog)
			continue
		}
		if len(homes) == 0 {
			p.notes = append(p.notes, fmt.Sprintf("program %q is in the homes of users, and there are none", prog.Name))
		}
		for _, h := range homes {
			c := prog
			c.Paths, c.Allow = inHomes(prog.Paths, prog.Allow, h.Dir)
			programs = append(programs, c)
		}
	}
	p.Programs = programs
	p.Exempt = chainsOfHomes(p.Exempt, homes)
	var resets []Exe
	for _, exe := range p.Reset {
		if !inHome(exe.Path) {
			resets = append(resets, exe)
			continue
		}
		for _, h := range homes {
			resets = append(resets, Exe{Path: ofHome(exe.Path, h.Dir), Args: exe.Args})
		}
	}
	p.Reset = resets
	if p.Desktop != nil {
		p.Desktop.Allow = chainsOfHomes(p.Desktop.Allow, homes)
	}
}

// SandboxSuffix is what the path of a compositor's socket is followed by in
// the path of the socket for its sandboxed clients.
const SandboxSuffix = ".sandbox"

// MaxSocketPath is the longest path that a socket can have, and
// MaxSocketPatterns how many patterns of them a policy can have.
const (
	MaxSocketPath     = 107
	MaxSocketPatterns = 8
)

// MatchSocket reports whether a path is one that pattern names: "*" in the
// pattern is any run of characters but "/", and every other character is
// itself. It must match glob_step in bpf/firewall.bpf.c, which is what
// decides.
func MatchSocket(pattern, path string) bool {
	p, t, starP, starT, star := 0, 0, 0, 0, false
	for {
		var pc byte
		if p < len(pattern) {
			pc = pattern[p]
		}
		if t == len(path) {
			if pc == '*' {
				p++
				continue
			}
			return pc == 0
		}
		switch {
		case pc == '*':
			star, starP, starT = true, p, t
			p++
		case pc == path[t]:
			p++
			t++
		case star && path[starT] != '/':
			starT++
			t, p = starT, starP+1
		default:
			return false
		}
	}
}

// Desktop names the sockets of the compositor, and who may connect to them.
// Anything else that connects to one is connected to the socket of the same
// path with SandboxSuffix after it. "firewall sandbox" makes that socket, and
// has the compositor treat what connects there as it does a program in a
// sandbox: it gets a window and no more. The compositor needs no change.
type Desktop struct {
	// Sockets are the paths where compositors listen, as patterns in
	// which "*" is any part of a name: "/run/user/*/wayland-*".
	Sockets []string `json:"sockets"`
	// Allow lists the lineages that connect to the compositor itself:
	// the programs that make up the desktop, such as its panel.
	Allow [][]Exe `json:"allow"`
}

// Environment describes the environment that a reset point has to be started
// with, by pointing at a process that has it.
type Environment struct {
	// Of is the lineage of that process: one that is started early in the
	// session and by nothing but the system, such as the desktop's panel.
	// Its environment is read as it is started.
	Of []Exe `json:"of"`
	// Except names the variables that the environment of a reset point may
	// have, lack, or have another value for. Whoever starts the reset point
	// chooses them, so they have to be ones that it does nothing with.
	Except []string `json:"except"`
	// Descriptors is "any" if a reset point may be started with files
	// open past the first three, which are its input and output. It may
	// not otherwise: what starts it could hand it a file that way. A
	// program only uses such a file if it is told of it, which the
	// environment is how, so "any" is for a desktop that leaves files
	// open in what it starts.
	Descriptors string `json:"descriptors"`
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
	// Writing covers creating, renaming and removing, and connecting to a
	// socket.
	Guard []string `json:"guard"`
	// Allow lists the lineages that may pass. A lineage is every
	// executable exec'd on the way from init to the process, in order, as
	// the daemon reports it for an access it would refuse.
	Allow [][]Exe `json:"allow"`
}

// Program is an executable that is not root's, and the files that it is made
// of, guarded as root's are by their owner: nothing writes them but the
// program itself, which is how it updates, and the lineages that may install
// it. A program is then trusted as an executable of root's is. It is in a
// lineage as an identity that an update passes on, it may be a reset point,
// and it is no longer what its lineage says once it maps code that is not its
// own or root's, or has a debugger.
//
// A file that is moved or linked into a program has to have been made by the
// program, or by a lineage it allows, and written by nothing else since: an
// update that is written beside the program and moved onto it is not then
// what another program wrote into it in the meantime.
type Program struct {
	// Name is how the program is reported, as a rule's is: no rule or
	// other program has it.
	Name string `json:"name"`
	// Paths are the program's files and directories. An executable in one
	// is the program, and a directory holds everything in it, to a depth of
	// twelve levels. A symbolic link holds where it leads as well.
	Paths []string `json:"paths"`
	// Allow lists the lineages that may install the program, besides the
	// program itself: write, make and replace its files.
	Allow [][]Exe `json:"allow"`
}

// RuleName returns the name of the rule, or program, that the kernel side
// knows by index i: the rules come first, and then the programs.
func (p *Policy) RuleName(i uint32) (string, bool) {
	if int(i) < len(p.Rules) {
		return p.Rules[i].Name, true
	}
	if j := int(i) - len(p.Rules); j < len(p.Programs) {
		return p.Programs[j].Name, true
	}
	return "", false
}

// InProgram reports whether path is part of a program of the policy: one of
// its paths, or in one, as they resolve now.
func (p *Policy) InProgram(path string) bool {
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return false
	}
	for _, prog := range p.Programs {
		for _, root := range prog.Paths {
			root = filepath.Clean(root)
			candidates := []string{root}
			if real, err := filepath.EvalSymlinks(root); err == nil && real != root {
				candidates = append(candidates, real)
			}
			for _, c := range candidates {
				if resolved == c || strings.HasPrefix(resolved, c+"/") {
					return true
				}
			}
		}
	}
	return false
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
	if p.namesHomes() {
		homes, err := Homes()
		if err != nil {
			return nil, fmt.Errorf("the homes that ~/ stands for: %w", err)
		}
		p.expand(homes)
	}
	return &p, nil
}

func (p *Policy) validate() error {
	if len(p.Rules) == 0 && len(p.Programs) == 0 {
		return errors.New("no rules")
	}
	member := make(map[string]string)
	for name, files := range p.Groups {
		if name == "" || strings.HasPrefix(name, "/") {
			return fmt.Errorf("groups: %q is not a group name: it cannot be empty or start with /", name)
		}
		if len(files) == 0 {
			return fmt.Errorf("groups: %s has no members", name)
		}
		for _, m := range files {
			if m == "" || strings.Contains(m, "/") {
				return fmt.Errorf("groups: %s: %q is not a bare name: a member is a name looked up on root's PATH", name, m)
			}
			if other, ok := member[m]; ok && other != name {
				return fmt.Errorf("groups: %s is in both %s and %s", m, other, name)
			}
			if _, isGroup := p.Groups[m]; isGroup && m != name {
				return fmt.Errorf("groups: %s: %s is the name of another group", name, m)
			}
			member[m] = name
		}
	}
	for exe, n := range p.Args {
		_, isGroup := p.Groups[exe]
		if g, ok := member[exe]; ok && !isGroup {
			return fmt.Errorf("args: %s is in group %s: count its arguments by the group's name", exe, g)
		}
		if !isGroup && !isPath(exe) && (exe == "" || strings.Contains(exe, "/")) {
			return fmt.Errorf("args: executable %q is neither an absolute path, one in ~/, a group, nor a bare name", exe)
		}
		if n < 1 || n > lineage.MaxArgs {
			return fmt.Errorf("args: %s counts %d arguments, it can count 1 to %d", exe, n, lineage.MaxArgs)
		}
	}
	for _, chain := range p.Exempt {
		if err := p.validateChain(chain); err != nil {
			return fmt.Errorf("exempt: %w", err)
		}
	}
	if len(p.Reset) > 0 && p.Environment == nil {
		return errors.New("reset: there is no environment to say what a reset point is started with")
	}
	for _, exe := range p.Reset {
		if err := p.validateChain([]Exe{exe}); err != nil {
			return fmt.Errorf("reset: %w", err)
		}
	}
	if env := p.Environment; env != nil {
		if err := p.validateChain(env.Of); err != nil {
			return fmt.Errorf("environment: of: %w", err)
		}
		// It is one process, and a home is of each user.
		if chainInHome(env.Of) {
			return errors.New("environment: of: a lineage in ~/ is one of each user, and this is one process")
		}
		if env.Descriptors != "" && env.Descriptors != "any" {
			return fmt.Errorf("environment: descriptors is %q, and can only be \"any\"", env.Descriptors)
		}
		for _, name := range env.Except {
			if name == "" || strings.ContainsAny(name, "=\x00") {
				return fmt.Errorf("environment: except: %q is not the name of a variable", name)
			}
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
			if !isPath(path) {
				return fmt.Errorf("rule %q: path %q is not absolute, or in ~/", r.Name, path)
			}
			for _, part := range strings.Split(filepath.Clean(path), "/") {
				if len(part) > MaxName {
					return fmt.Errorf("rule %q: path %q: %q is longer than the %d bytes that a guarded name can be", r.Name, path, part, MaxName)
				}
			}
		}
		if _, err := r.mask(); err != nil {
			return fmt.Errorf("rule %q: %w", r.Name, err)
		}
		for _, chain := range r.Allow {
			if err := p.validateChain(chain); err != nil {
				return fmt.Errorf("rule %q: %w", r.Name, err)
			}
		}
	}
	for i, prog := range p.Programs {
		if prog.Name == "" {
			return fmt.Errorf("program %d has no name", i+1)
		}
		if names[prog.Name] {
			return fmt.Errorf("two rules or programs are named %q", prog.Name)
		}
		names[prog.Name] = true
		if len(prog.Paths) == 0 {
			return fmt.Errorf("program %q has no paths", prog.Name)
		}
		for _, path := range prog.Paths {
			if !isPath(path) {
				return fmt.Errorf("program %q: path %q is not absolute, or in ~/", prog.Name, path)
			}
			for _, part := range strings.Split(filepath.Clean(path), "/") {
				if len(part) > MaxName {
					return fmt.Errorf("program %q: path %q: %q is longer than the %d bytes that a guarded name can be", prog.Name, path, part, MaxName)
				}
			}
		}
		for _, chain := range prog.Allow {
			if err := p.validateChain(chain); err != nil {
				return fmt.Errorf("program %q: %w", prog.Name, err)
			}
		}
	}
	if d := p.Desktop; d != nil {
		if len(d.Sockets) == 0 {
			return errors.New("desktop: no sockets")
		}
		if len(d.Sockets) > MaxSocketPatterns {
			return fmt.Errorf("desktop: more than %d sockets", MaxSocketPatterns)
		}
		for _, pattern := range d.Sockets {
			if !filepath.IsAbs(pattern) {
				return fmt.Errorf("desktop: socket %q is not an absolute path", pattern)
			}
			if len(pattern)+len(SandboxSuffix) > MaxSocketPath {
				return fmt.Errorf("desktop: socket %q is too long a path", pattern)
			}
		}
		for _, chain := range d.Allow {
			if err := p.validateChain(chain); err != nil {
				return fmt.Errorf("desktop: %w", err)
			}
		}
	}
	return nil
}

// validateChain checks one lineage of the policy.
func (p *Policy) validateChain(chain []Exe) error {
	if len(chain) == 0 {
		return errors.New("an empty lineage")
	}
	if len(chain) > lineage.MaxChain {
		return fmt.Errorf("a lineage of %d executables, the most is %d", len(chain), lineage.MaxChain)
	}
	for _, exe := range chain {
		if _, isGroup := p.Groups[exe.Path]; !isGroup {
			for group, members := range p.Groups {
				if slices.Contains(members, exe.Path) {
					return fmt.Errorf("%s is in group %q: write the group's name, %q", exe.Path, group, group)
				}
			}
			if !isPath(exe.Path) && (exe.Path == "" || strings.Contains(exe.Path, "/")) {
				return fmt.Errorf("executable %q is neither an absolute path, one in ~/, a group, nor a bare name", exe.Path)
			}
		}
		n, counted := p.Args[exe.Path]
		switch {
		case len(exe.Args) > 0 && !counted:
			return fmt.Errorf("%s is given arguments, but args does not count any for it", exe.Path)
		case len(exe.Args) > n:
			return fmt.Errorf("%s is given %d arguments, and args counts %d", exe.Path, len(exe.Args), n)
		}
		size := 0
		for _, arg := range exe.Args {
			if strings.ContainsRune(arg, 0) {
				return fmt.Errorf("an argument of %s has a zero byte", exe.Path)
			}
			size += len(arg) + 1
		}
		if size >= lineage.ArgWindow {
			return fmt.Errorf("the arguments of %s are %d bytes, which is past what is read of a command line", exe.Path, size)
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

// MaxName is the longest part of a path that can be guarded by its name.
const MaxName = 62

// Entry is a name in a directory.
type Entry struct {
	Dir  lineage.ID
	Name string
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
	// Entries has the names that are guarded where they are, whether or
	// not anything has the name: the last part of every guarded path, or
	// the first part of it that does not exist. With Pin in its mask an
	// entry is a directory on the way to a guarded path.
	Entries map[Entry]Target
	Allowed map[Allowed]struct{}
	// Counted has the executables whose arguments are counted, as they are
	// in a lineage, and how many.
	Counted map[lineage.ID]uint32
	// Exempt has the hashes of the lineages that no rule applies to.
	Exempt map[uint64]struct{}
	// DesktopSockets has the patterns of the paths of compositors'
	// sockets.
	DesktopSockets []string
	// DesktopAllowed has the hashes of the lineages that connect to the
	// compositor itself.
	DesktopAllowed map[uint64]struct{}
	// Resets has the reset points, as they are in a lineage.
	Resets map[lineage.Link]struct{}
	// Anchors has the hashes of the lineages of the processes whose
	// environment a reset point has to be started with.
	Anchors map[uint64]struct{}
	// AnyDescriptors is whether a reset point may be started with
	// descriptors open past the first three.
	AnyDescriptors bool
	// EnvExcept has the lineage.EnvName of the variables that may differ.
	EnvExcept map[uint64]struct{}
	// Names has the path of every file and executable the policy names.
	Names map[lineage.ID]string
	// Warnings say what in the policy does not hold on this system.
	Warnings []string
}

// Identify returns what the executable at a path is in a lineage. For one
// that is root's it is an identity, which the kernel side keeps, and which is
// still that of the path after the file there has been replaced by an update.
// The path has no symbolic links.
type Identify func(path string) (lineage.ID, error)

// FileIdentity is an Identify that returns the file, which is what an
// executable is in a lineage when it is not root's. It serves to check a
// policy without the kernel side.
func FileIdentity(path string) (lineage.ID, error) {
	return lineage.Stat(path)
}

// IdentifyGroup makes files one identity, and returns it.
type IdentifyGroup func(name string, files []string) (lineage.ID, error)

// FileGroupIdentity is an IdentifyGroup for checking a policy without the kernel side.
func FileGroupIdentity(name string, files []string) (lineage.ID, error) {
	h := fnv.New64a()
	h.Write([]byte(name))
	return lineage.ID{Dev: lineage.IdentityDev, Ino: h.Sum64()}, nil
}

// lookMember finds a group member on this process's PATH: for the daemon,
// root's, as it was started. Only a file of root's is a member.
func lookMember(m string) (found, resolved string, err error) {
	if found, err = exec.LookPath(m); err != nil {
		return "", "", err
	}
	if !filepath.IsAbs(found) {
		return "", "", fmt.Errorf("%s is found at %s, which is not an absolute path", m, found)
	}
	if resolved, err = filepath.EvalSymlinks(found); err != nil {
		return "", "", err
	}
	var st syscall.Stat_t
	if err = syscall.Stat(resolved, &st); err != nil {
		return "", "", err
	}
	if st.Uid != 0 {
		return "", "", fmt.Errorf("%s is %s, which is not root's", m, resolved)
	}
	return found, resolved, nil
}

// Compile resolves the policy's paths. seed is the daemon's secret for
// hashes of lineages, and key for those of arguments. A path that cannot be
// resolved is left out with a warning: a file that does not exist yet is not
// guarded, and a lineage with a missing executable matches nothing.
func (p *Policy) Compile(seed, key uint64, identify Identify, group IdentifyGroup) *Compiled {
	c := &Compiled{
		Warnings:       slices.Clone(p.notes),
		Protected:      make(map[lineage.ID]Target),
		Entries:        make(map[Entry]Target),
		Allowed:        make(map[Allowed]struct{}),
		Counted:        make(map[lineage.ID]uint32),
		Exempt:         make(map[uint64]struct{}),
		DesktopAllowed: make(map[uint64]struct{}),
		Resets:         make(map[lineage.Link]struct{}),
		Anchors:        make(map[uint64]struct{}),
		EnvExcept:      make(map[uint64]struct{}),
		Names:          make(map[lineage.ID]string),
	}
	warn := func(format string, args ...any) {
		c.Warnings = append(c.Warnings, fmt.Sprintf(format, args...))
	}

	// identity returns what the executable at path is in a lineage. Two
	// paths to one file, by a symbolic link or a hard link, are the same.
	type result struct {
		id  lineage.ID
		err error
	}
	identities := make(map[string]result)
	// A file that is a member of a group is what the group is, however
	// the policy names it. The groups block fills this before anything
	// else looks a path up, and a name not in it is not a member.
	memberOf := make(map[lineage.ID]string)
	identity := func(where, path string) (lineage.ID, error) {
		if r, ok := identities[path]; ok {
			return r.id, r.err
		}
		var r result
		var resolved string
		var err error
		if filepath.IsAbs(path) {
			resolved, err = filepath.EvalSymlinks(path)
		} else {
			// A bare name is looked up on this process's PATH, as a
			// group member is: only a file of root's is a member.
			_, resolved, err = lookMember(path)
		}
		if err == nil {
			if id, err := lineage.Stat(resolved); err == nil {
				if group, ok := memberOf[id]; ok {
					if r, ok := identities[group]; ok {
						return r.id, r.err
					}
				}
			}
		}
		if err == nil {
			r.id, err = identify(resolved)
		}
		r.err = err
		if err == nil {
			if _, known := c.Names[r.id]; !known {
				c.Names[r.id] = resolved
				// A program of the policy is guarded as root's are.
				if err := lineage.Untrusted(resolved); err != nil && !p.InProgram(resolved) {
					warn("%s trusts %s, which a user other than root can change: %v", where, path, err)
				}
			}
		}
		identities[path] = r
		return r.id, r.err
	}

	// Groups first: what a member is, everywhere, is its group. The
	// members are kept by file, so a second name for the same file is
	// what the group is too.
	owner := memberOf
	for _, name := range slices.Sorted(maps.Keys(p.Groups)) {
		var files, paths []string
		for _, m := range p.Groups[name] {
			found, resolved, err := lookMember(m)
			if err != nil {
				warn("group %q: %v: it is not in the group", name, err)
				continue
			}
			id, err := lineage.Stat(resolved)
			if err != nil {
				warn("group %q: %v: it is not in the group", name, err)
				continue
			}
			if other, ok := owner[id]; ok && other != name {
				warn("group %q: %s is the same file as a member of group %q, which wins", name, m, other)
				continue
			}
			owner[id] = name
			if err := lineage.Untrusted(resolved); err != nil {
				warn("group %q trusts %s, which a user other than root can change: %v", name, found, err)
			}
			files, paths = append(files, resolved), append(paths, found)
		}
		if len(files) == 0 {
			identities[name] = result{err: fmt.Errorf("group %q has no member that exists", name)}
			continue
		}
		id, err := group(name, files)
		identities[name] = result{id: id, err: err}
		if err != nil {
			continue
		}
		c.Names[id] = name
		// By the path as listed, and by the path it resolves to, so a
		// second name for the same file is what the group is too.
		for _, m := range paths {
			identities[m] = result{id: id}
			if resolved, err := filepath.EvalSymlinks(m); err == nil {
				identities[resolved] = result{id: id}
			}
		}
	}

	// Sorted, so that warnings come in the same order every time.
	for _, exe := range slices.Sorted(maps.Keys(p.Args)) {
		// A path to a member, by a second name for the same file, is what
		// the group is, so it is counted by the group's name, not by the
		// path.
		id, err := identity("args", exe)
		if err != nil {
			warn("args: %s: %v: its arguments are not counted until it exists", exe, err)
			continue
		}
		if _, isGroup := p.Groups[exe]; !isGroup {
			if group, ok := c.Names[id]; ok && p.Groups[group] != nil {
				warn("args: %s is in group %q: count its arguments by the group's name, %q", exe, group, group)
				continue
			}
		}
		// Two names for one file: the kernel side can count only one way.
		c.Counted[id] = max(c.Counted[id], uint32(p.Args[exe]))
	}

	// link returns what one executable of the policy is in a lineage. where
	// says what it is for, in warnings.
	link := func(where string, exe Exe) (lineage.Link, error) {
		id, err := identity(where, exe.Path)
		if err != nil {
			return lineage.Link{}, err
		}
		l := lineage.Link{Exe: id}
		if _, counted := c.Counted[id]; counted {
			l.Args = lineage.HashArgs(key, exe.Args, false)
		} else if len(exe.Args) > 0 {
			// A member of a group is what the group is, so its arguments
			// are counted by the group's name, and not by the path.
			if group, ok := c.Names[id]; ok && p.Groups[group] != nil {
				return lineage.Link{}, fmt.Errorf("%s is in group %q: give arguments by the group's name, %q", exe.Path, group, group)
			}
			// validate saw args count it, and since then it is gone.
			return lineage.Link{}, fmt.Errorf("the arguments of %s are not counted", exe.Path)
		}
		return l, nil
	}
	// hash returns the hash of a lineage of the policy.
	hash := func(where string, chain []Exe) (uint64, bool) {
		links := make([]lineage.Link, len(chain))
		for j, exe := range chain {
			l, err := link(where, exe)
			if err != nil {
				warn("%s: %v: the lineage ending in %s matches nothing", where, err, chain[len(chain)-1].Path)
				return 0, false
			}
			links[j] = l
		}
		return lineage.Fold(seed, links), true
	}

	if env := p.Environment; env != nil {
		c.AnyDescriptors = env.Descriptors == "any"
		if h, ok := hash("environment", env.Of); ok {
			c.Anchors[h] = struct{}{}
		}
		for _, name := range env.Except {
			c.EnvExcept[lineage.EnvName(key, name)] = struct{}{}
		}
		for _, exe := range p.Reset {
			l, err := link("reset", exe)
			if err != nil {
				warn("reset: %v: it is not a reset point until it exists", err)
				continue
			}
			c.Resets[l] = struct{}{}
		}
	}
	for _, chain := range p.Exempt {
		if h, ok := hash("exempt", chain); ok {
			c.Exempt[h] = struct{}{}
		}
	}
	for i, r := range p.Rules {
		where := fmt.Sprintf("rule %q", r.Name)
		mask, _ := r.mask()
		for _, path := range r.Paths {
			path = filepath.Clean(path)
			c.entries(path, uint32(i), mask, func(format string, args ...any) {
				warn(where+": "+format, args...)
			})
			id, err := lineage.Stat(path)
			if err != nil {
				continue
			}
			if prev, ok := c.Protected[id]; ok && prev.Rule != uint32(i) {
				warn("%s: %s is already guarded by rule %q, which wins", where, path, p.Rules[prev.Rule].Name)
				continue
			}
			c.Protected[id] = Target{Rule: uint32(i), Mask: mask}
			c.Names[id] = path
		}
		for _, chain := range r.Allow {
			if h, ok := hash(where, chain); ok {
				c.Allowed[Allowed{Rule: uint32(i), Hash: h}] = struct{}{}
			}
		}
	}
	// Programs are guarded as rules are, after them, and may write
	// themselves.
	for j, prog := range p.Programs {
		i := uint32(len(p.Rules) + j)
		where := fmt.Sprintf("program %q", prog.Name)
		mask := uint32(Write | Self)
		for _, path := range prog.Paths {
			path = filepath.Clean(path)
			c.entries(path, i, mask, func(format string, args ...any) {
				warn(where+": "+format, args...)
			})
			id, err := lineage.Stat(path)
			if err != nil {
				continue
			}
			if prev, ok := c.Protected[id]; ok && prev.Rule != i {
				name, _ := p.RuleName(prev.Rule)
				warn("%s: %s is already guarded by %q, which wins", where, path, name)
				continue
			}
			c.Protected[id] = Target{Rule: i, Mask: mask}
			c.Names[id] = path
		}
		for _, chain := range prog.Allow {
			if h, ok := hash(where, chain); ok {
				c.Allowed[Allowed{Rule: i, Hash: h}] = struct{}{}
			}
		}
	}
	if d := p.Desktop; d != nil {
		c.DesktopSockets = d.Sockets
		for _, chain := range d.Allow {
			if h, ok := hash("desktop", chain); ok {
				c.DesktopAllowed[h] = struct{}{}
			}
		}
	}
	return c
}

// entries guards path by its names: the last, or the first of something
// that does not exist, and pins the directories before it. And the same for
// where the path leads, if a part of it is a symbolic link.
func (c *Compiled) entries(path string, rule, mask uint32, warn func(string, ...any)) {
	c.entriesOf(path, rule, mask, warn)
	// The longest part of the path that exists is where its links lead.
	rest := ""
	for at := path; at != "/"; at = filepath.Dir(at) {
		if real, err := filepath.EvalSymlinks(at); err == nil {
			if real = filepath.Join(real, rest); real != path {
				c.entriesOf(real, rule, mask, warn)
			}
			return
		}
		rest = filepath.Join(filepath.Base(at), rest)
	}
}

func (c *Compiled) entriesOf(path string, rule, mask uint32, warn func(string, ...any)) {
	if path == "/" {
		return
	}
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	dir := "/"
	for i, part := range parts {
		if len(part) > MaxName {
			warn("%s: %q is too long a name to guard", path, part)
			return
		}
		id, err := lineage.Stat(dir)
		if err != nil {
			warn("%v: %s is not guarded", err, path)
			return
		}
		entry := Entry{Dir: id, Name: part}
		t := c.Entries[entry]
		next := filepath.Join(dir, part)
		_, err = os.Lstat(next)
		if last := i == len(parts)-1; last || err != nil {
			if !last {
				warn("%s does not exist: nothing can be made at %s but by the lineages allowed", path, next)
			}
			if t.Mask&(Read|Write) != 0 && t.Rule != rule {
				warn("%s is already guarded by another rule, which wins", next)
				return
			}
			t.Rule = rule
			t.Mask |= mask
			c.Entries[entry] = t
			return
		}
		t.Mask |= Pin
		c.Entries[entry] = t
		dir = next
	}
}

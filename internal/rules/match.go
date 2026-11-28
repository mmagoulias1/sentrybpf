package rules

import (
	"path"
	"strings"
)

// Parents that mean the shell is the container entrypoint or the runtime
// starting that entrypoint, not a shell started later.
var entryParents = map[string]bool{
	"sh":                      true,
	"bash":                    true,
	"dash":                    true,
	"runc":                    true,
	"containerd-shim":         true,
	"containerd-shim-runc-v1": true,
	"containerd-shim-runc-v2": true,
	"docker-containerd-shim":  true,
	"docker-init":             true,
}

// Event is the userspace view the matcher sees.
type Event struct {
	Type        string
	Comm        string
	ParentComm  string
	Path        string
	Flags       uint32
	Port        uint32
	Family      uint32
	Unspecified bool
	UID         uint32
	NewUID      uint32
	InContainer bool
}

// Match returns every rule that fits ev, in file order.
func (s *Set) Match(ev Event) []Rule {
	var hit []Rule
	for _, c := range s.rules {
		if matchOne(s.allow, c, ev) {
			hit = append(hit, c.rule)
		}
	}
	return hit
}

func matchOne(allow map[uint32]bool, c compiled, ev Event) bool {
	m := c.rule.Match
	if m.Event != ev.Type {
		return false
	}
	if m.InContainer != nil && *m.InContainer != ev.InContainer {
		return false
	}
	if len(m.Comm) > 0 && !commMatch(m.Comm, ev) {
		return false
	}
	if len(c.globs) > 0 && !globMatch(c.globs, ev.Path) {
		return false
	}
	if m.Write && !isWrite(ev.Flags) {
		return false
	}
	// The caller comm matters when runc execs the entrypoint itself.
	// In that case comm is runc:[2:INIT] and the parent comm may be unreadable.
	if m.ParentNotShell && (entryParent(ev.ParentComm) || entryParent(ev.Comm)) {
		return false
	}
	if m.PortNotAllowlisted {
		if ev.Family != 2 && ev.Family != 10 {
			return false
		}
		if ev.Port == 0 || allow[ev.Port] || ev.Unspecified {
			return false
		}
	}
	if m.CallerNotRoot && ev.UID == 0 {
		return false
	}
	if m.UIDChangeTo != nil && ev.NewUID != *m.UIDChangeTo {
		return false
	}
	return true
}

func entryParent(comm string) bool {
	if entryParents[comm] {
		return true
	}
	// runc names its init thread runc:[2:INIT]. That process is the runtime.
	return strings.HasPrefix(comm, "runc")
}

func commMatch(want []string, ev Event) bool {
	name := ev.Comm
	if ev.Type == "exec" {
		name = path.Base(ev.Path)
	}
	for _, c := range want {
		if c == name {
			return true
		}
	}
	return false
}

func globMatch(globs []string, p string) bool {
	p = strings.TrimSpace(p)
	for _, g := range globs {
		ok, err := path.Match(g, p)
		if err == nil && ok {
			return true
		}
	}
	return false
}

// isWrite is true when open flags ask for write access.
// O_ACCMODE is 3 and O_RDONLY is 0.
func isWrite(flags uint32) bool {
	return flags&3 != 0
}

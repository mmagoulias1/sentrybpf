package rules

import (
	"fmt"
	"io"
	"os"
	"path/filepath"

	"gopkg.in/yaml.v3"
)

var severities = map[string]bool{
	"low":    true,
	"medium": true,
	"high":   true,
}

var events = map[string]bool{
	"exec":    true,
	"connect": true,
	"open":    true,
	"setuid":  true,
	"exit":    true,
}

// File is the on-disk rule document.
type File struct {
	AllowPorts []int  `yaml:"allow_ports"`
	Rules      []Rule `yaml:"rules"`
}

// Rule is one detection.
type Rule struct {
	Name        string `yaml:"name"`
	Severity    string `yaml:"severity"`
	Description string `yaml:"description"`
	Match       Match  `yaml:"match"`
}

// Match is the set of fields that must all be true.
type Match struct {
	Event              string   `yaml:"event"`
	Comm               []string `yaml:"comm,omitempty"`
	PathGlob           []string `yaml:"path_glob,omitempty"`
	Write              bool     `yaml:"write,omitempty"`
	InContainer        *bool    `yaml:"in_container,omitempty"`
	ParentNotShell     bool     `yaml:"parent_not_shell,omitempty"`
	PortNotAllowlisted bool     `yaml:"port_not_allowlisted,omitempty"`
	UIDChangeTo        *uint32  `yaml:"uid_change_to,omitempty"`
	CallerNotRoot      bool     `yaml:"caller_not_root,omitempty"`
}

// Set is a validated rule file ready to match events.
type Set struct {
	allow  map[uint32]bool
	rules  []compiled
	byName map[string]Rule
}

type compiled struct {
	rule  Rule
	globs []string
}

// Load reads and validates a rule file.
func Load(path string) (*Set, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return Parse(path, f)
}

// Parse validates YAML from r. The path is only used in error text.
func Parse(path string, r io.Reader) (*Set, error) {
	dec := yaml.NewDecoder(r)
	dec.KnownFields(true)
	var doc File
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return nil, fmt.Errorf("%s: extra document", path)
		}
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return compile(path, doc)
}

func compile(path string, doc File) (*Set, error) {
	s := &Set{
		allow:  make(map[uint32]bool),
		byName: make(map[string]Rule),
	}
	for _, p := range doc.AllowPorts {
		if p < 0 || p > 65535 {
			return nil, fmt.Errorf("%s: allow port %d is out of range", path, p)
		}
		s.allow[uint32(p)] = true
	}
	for i, rule := range doc.Rules {
		if err := checkRule(path, i, rule); err != nil {
			return nil, err
		}
		if _, ok := s.byName[rule.Name]; ok {
			return nil, fmt.Errorf("%s: duplicate rule %q", path, rule.Name)
		}
		globs := append([]string(nil), rule.Match.PathGlob...)
		for _, g := range globs {
			if _, err := filepath.Match(g, "x"); err != nil {
				return nil, fmt.Errorf("%s: rule %q: bad glob %q", path, rule.Name, g)
			}
		}
		s.byName[rule.Name] = rule
		s.rules = append(s.rules, compiled{rule: rule, globs: globs})
	}
	return s, nil
}

func checkRule(path string, i int, rule Rule) error {
	where := fmt.Sprintf("%s: rule %d", path, i+1)
	if rule.Name == "" {
		return fmt.Errorf("%s: name is empty", where)
	}
	where = fmt.Sprintf("%s: rule %q", path, rule.Name)
	if !severities[rule.Severity] {
		return fmt.Errorf("%s: severity must be low, medium or high", where)
	}
	if rule.Description == "" {
		return fmt.Errorf("%s: description is empty", where)
	}
	if !events[rule.Match.Event] {
		return fmt.Errorf("%s: unknown event %q", where, rule.Match.Event)
	}
	if rule.Match.PortNotAllowlisted && rule.Match.Event != "connect" {
		return fmt.Errorf("%s: port_not_allowlisted requires event connect", where)
	}
	if rule.Match.Write && rule.Match.Event != "open" {
		return fmt.Errorf("%s: write requires event open", where)
	}
	if rule.Match.UIDChangeTo != nil && rule.Match.Event != "setuid" {
		return fmt.Errorf("%s: uid_change_to requires event setuid", where)
	}
	if rule.Match.CallerNotRoot && rule.Match.Event != "setuid" {
		return fmt.Errorf("%s: caller_not_root requires event setuid", where)
	}
	if rule.Match.ParentNotShell && rule.Match.Event != "exec" {
		return fmt.Errorf("%s: parent_not_shell requires event exec", where)
	}
	return nil
}

// Names returns rule names in file order.
func (s *Set) Names() []string {
	out := make([]string, len(s.rules))
	for i, c := range s.rules {
		out[i] = c.rule.Name
	}
	return out
}

// Rule returns one rule by name.
func (s *Set) Rule(name string) (Rule, bool) {
	r, ok := s.byName[name]
	return r, ok
}

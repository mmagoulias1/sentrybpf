package rules

import (
	"strings"
	"testing"
)

func load(t *testing.T, y string) *Set {
	t.Helper()
	s, err := Parse("test.yaml", strings.NewReader(y))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestMatchTable(t *testing.T) {
	s := load(t, `
allow_ports: [80, 443]
rules:
  - name: container_shell
    severity: high
    description: shell started in a container
    match:
      event: exec
      comm: [sh, bash, dash]
      in_container: true
      parent_not_shell: true
  - name: sensitive_write
    severity: high
    description: write to a sensitive file
    match:
      event: open
      write: true
      in_container: true
      path_glob:
        - /etc/passwd
        - /etc/shadow
        - /root/.ssh/*
        - /var/tmp/sentrybpf-fixtures/passwd
        - /var/tmp/sentrybpf-fixtures/shadow
        - /var/tmp/sentrybpf-fixtures/ssh/*
  - name: unexpected_connect
    severity: medium
    description: outbound connect off the allowlist
    match:
      event: connect
      in_container: true
      port_not_allowlisted: true
  - name: setuid_root
    severity: high
    description: non-root process called setuid(0)
    match:
      event: setuid
      caller_not_root: true
      uid_change_to: 0
  - name: tmp_exec
    severity: high
    description: binary executed from a temp directory
    match:
      event: exec
      path_glob:
        - /tmp/*
        - /dev/shm/*
`)

	in := true
	cases := []struct {
		name string
		ev   Event
		want []string
	}{
		{"shell from python", Event{Type: "exec", Path: "/bin/sh", ParentComm: "python", InContainer: in}, []string{"container_shell"}},
		{"shell from bash entrypoint", Event{Type: "exec", Path: "/bin/bash", ParentComm: "bash", InContainer: in}, nil},
		{"shell from runc", Event{Type: "exec", Path: "/bin/sh", ParentComm: "runc", InContainer: in}, nil},
		{"shell from runc init", Event{Type: "exec", Path: "/usr/bin/bash", Comm: "runc:[2:INIT]", InContainer: in}, nil},
		{"shell on host", Event{Type: "exec", Path: "/bin/sh", ParentComm: "python", InContainer: false}, nil},
		{"dash", Event{Type: "exec", Path: "/usr/bin/dash", ParentComm: "nginx", InContainer: in}, []string{"container_shell"}},
		{"write passwd", Event{Type: "open", Path: "/etc/passwd", Flags: 1, InContainer: in}, []string{"sensitive_write"}},
		{"write fixture ssh", Event{Type: "open", Path: "/var/tmp/sentrybpf-fixtures/ssh/key", Flags: 2, InContainer: in}, []string{"sensitive_write"}},
		{"read passwd", Event{Type: "open", Path: "/etc/passwd", Flags: 0, InContainer: in}, nil},
		{"write other", Event{Type: "open", Path: "/tmp/note", Flags: 1, InContainer: in}, nil},
		{"write on host", Event{Type: "open", Path: "/etc/shadow", Flags: 1, InContainer: false}, nil},
		{"connect high port", Event{Type: "connect", Family: 2, Port: 4444, InContainer: in}, []string{"unexpected_connect"}},
		{"connect https", Event{Type: "connect", Family: 10, Port: 443, InContainer: in}, nil},
		{"connect http", Event{Type: "connect", Family: 2, Port: 80, InContainer: in}, nil},
		{"connect port zero", Event{Type: "connect", Family: 2, Port: 0, InContainer: in}, nil},
		{"connect unspecified", Event{Type: "connect", Family: 2, Port: 8080, Unspecified: true, InContainer: in}, nil},
		{"connect unix", Event{Type: "connect", Family: 1, Port: 9, InContainer: in}, nil},
		{"connect on host", Event{Type: "connect", Family: 2, Port: 9, InContainer: false}, nil},
		{"setuid root", Event{Type: "setuid", UID: 1000, NewUID: 0, InContainer: in}, []string{"setuid_root"}},
		{"setuid root on host", Event{Type: "setuid", UID: 1000, NewUID: 0}, []string{"setuid_root"}},
		{"setuid from root", Event{Type: "setuid", UID: 0, NewUID: 0}, nil},
		{"setuid other", Event{Type: "setuid", UID: 1000, NewUID: 5}, nil},
		{"tmp exec", Event{Type: "exec", Path: "/tmp/true", ParentComm: "python", InContainer: in}, []string{"tmp_exec"}},
		{"shm exec", Event{Type: "exec", Path: "/dev/shm/true"}, []string{"tmp_exec"}},
		{"usr exec", Event{Type: "exec", Path: "/usr/bin/true"}, nil},
		{"nested tmp", Event{Type: "exec", Path: "/tmp/dir/true"}, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := names(s.Match(tc.ev))
			if strings.Join(got, ",") != strings.Join(tc.want, ",") {
				t.Fatalf("got %v want %v", got, tc.want)
			}
		})
	}
}

func TestRejectsBadRules(t *testing.T) {
	cases := []struct {
		name string
		yaml string
		part string
	}{
		{"unknown field", "allow_ports: []\nrules: []\nextra: 1\n", "field extra"},
		{"unknown match", "rules:\n  - name: a\n    severity: low\n    description: d\n    match:\n      event: exec\n      nope: true\n", "field nope"},
		{"empty name", "rules:\n  - name: \"\"\n    severity: low\n    description: d\n    match:\n      event: exec\n", "name is empty"},
		{"bad severity", "rules:\n  - name: a\n    severity: urgent\n    description: d\n    match:\n      event: exec\n", "severity"},
		{"empty description", "rules:\n  - name: a\n    severity: low\n    description: \"\"\n    match:\n      event: exec\n", "description"},
		{"bad event", "rules:\n  - name: a\n    severity: low\n    description: d\n    match:\n      event: fork\n", "unknown event"},
		{"port on exec", "rules:\n  - name: a\n    severity: low\n    description: d\n    match:\n      event: exec\n      port_not_allowlisted: true\n", "port_not_allowlisted"},
		{"write on exec", "rules:\n  - name: a\n    severity: low\n    description: d\n    match:\n      event: exec\n      write: true\n", "write requires"},
		{"uid on exec", "rules:\n  - name: a\n    severity: low\n    description: d\n    match:\n      event: exec\n      uid_change_to: 0\n", "uid_change_to"},
		{"duplicate", "rules:\n  - name: a\n    severity: low\n    description: d\n    match: {event: exec}\n  - name: a\n    severity: low\n    description: d\n    match: {event: exit}\n", "duplicate"},
		{"bad port", "allow_ports: [70000]\nrules: []\n", "out of range"},
		{"bad glob", "rules:\n  - name: a\n    severity: low\n    description: d\n    match:\n      event: exec\n      path_glob: ['[']\n", "bad glob"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse("bad.yaml", strings.NewReader(tc.yaml))
			if err == nil {
				t.Fatal("expected an error")
			}
			if !strings.Contains(err.Error(), tc.part) {
				t.Fatalf("error %q does not contain %q", err, tc.part)
			}
		})
	}
}

func TestDefaultFile(t *testing.T) {
	s, err := Load("../../rules/default.yaml")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"container_shell", "sensitive_write", "unexpected_connect", "setuid_root", "tmp_exec"}
	if strings.Join(s.Names(), ",") != strings.Join(want, ",") {
		t.Fatalf("names %v", s.Names())
	}
}

func TestLoadMissing(t *testing.T) {
	if _, err := Load("missing-rules.yaml"); err == nil {
		t.Fatal("expected an error")
	}
}

func TestNamesAndLookup(t *testing.T) {
	s := load(t, "rules:\n  - name: a\n    severity: low\n    description: d\n    match: {event: exit}\n")
	if got := strings.Join(s.Names(), ","); got != "a" {
		t.Fatalf("names %s", got)
	}
	if _, ok := s.Rule("missing"); ok {
		t.Fatal("missing rule")
	}
	if _, ok := s.Rule("a"); !ok {
		t.Fatal("lookup")
	}
}

func names(rs []Rule) []string {
	out := make([]string, len(rs))
	for i, r := range rs {
		out[i] = r.Name
	}
	return out
}

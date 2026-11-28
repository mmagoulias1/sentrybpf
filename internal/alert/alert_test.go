package alert

import (
	"bytes"
	"strings"
	"testing"
)

func TestSummary(t *testing.T) {
	in := strings.Join([]string{
		`{"rule":"tmp_exec","container_name":"web"}`,
		`{"rule":"tmp_exec","container_name":"web"}`,
		`{"rule":"container_shell","container_name":"app"}`,
	}, "\n") + "\n"
	s, err := Summarize(strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	if s.Total != 3 || s.Rules["tmp_exec"] != 2 || s.Containers["app"] != 1 {
		t.Fatalf("summary %+v", s)
	}
	var buf bytes.Buffer
	s.Format(&buf)
	if !strings.Contains(buf.String(), "tmp_exec 2") {
		t.Fatalf("format:\n%s", buf.String())
	}
}

func TestSummaryRejectsGarbage(t *testing.T) {
	if _, err := Summarize(strings.NewReader("not-json\n")); err == nil {
		t.Fatal("expected an error")
	}
	if _, err := Summarize(strings.NewReader("{}\n")); err == nil {
		t.Fatal("expected a missing rule error")
	}
}

func TestWriter(t *testing.T) {
	var buf bytes.Buffer
	w := NewWriter(&buf)
	if err := w.Write(Alert{Rule: "tmp_exec", ContainerID: "host", ContainerName: "host"}); err != nil {
		t.Fatal(err)
	}
	if w.Count() != 1 {
		t.Fatal(w.Count())
	}
	if !strings.Contains(buf.String(), `"rule":"tmp_exec"`) {
		t.Fatalf("line %s", buf.String())
	}
}

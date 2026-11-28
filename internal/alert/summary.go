package alert

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"sort"
)

// Summary counts alerts by rule and by container name.
type Summary struct {
	Rules      map[string]int
	Containers map[string]int
	Total      int
}

func Summarize(r io.Reader) (Summary, error) {
	s := Summary{Rules: map[string]int{}, Containers: map[string]int{}}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	line := 0
	for sc.Scan() {
		line++
		text := sc.Text()
		if text == "" {
			continue
		}
		var a Alert
		if err := json.Unmarshal([]byte(text), &a); err != nil {
			return Summary{}, fmt.Errorf("line %d: %w", line, err)
		}
		if a.Rule == "" {
			return Summary{}, fmt.Errorf("line %d: missing rule", line)
		}
		s.Rules[a.Rule]++
		name := a.ContainerName
		if name == "" {
			name = a.ContainerID
		}
		s.Containers[name]++
		s.Total++
	}
	if err := sc.Err(); err != nil {
		return Summary{}, err
	}
	return s, nil
}

func (s Summary) Format(w io.Writer) {
	fmt.Fprintf(w, "alerts %d\n", s.Total)
	fmt.Fprintln(w, "rules")
	for _, name := range sortedKeys(s.Rules) {
		fmt.Fprintf(w, "  %s %d\n", name, s.Rules[name])
	}
	fmt.Fprintln(w, "containers")
	for _, name := range sortedKeys(s.Containers) {
		fmt.Fprintf(w, "  %s %d\n", name, s.Containers[name])
	}
}

func sortedKeys(m map[string]int) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

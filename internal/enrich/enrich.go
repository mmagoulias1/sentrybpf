package enrich

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"
)

var idExact = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Info is what userspace adds to a kernel event.
type Info struct {
	ContainerID   string
	ContainerName string
	ParentComm    string
	Exe           string
	InContainer   bool
}

type cached struct {
	id   string
	name string
}

// Cache remembers pid and cgroup lookups. Pid entries are removed on process exit.
type Cache struct {
	mu       sync.Mutex
	byPID    map[uint32]cached
	byCgroup map[uint64]cached
	client   *http.Client
}

func New() *Cache {
	return &Cache{
		byPID:    make(map[uint32]cached),
		byCgroup: make(map[uint64]cached),
		client: &http.Client{
			Timeout: 300 * time.Millisecond,
			Transport: &http.Transport{
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					var d net.Dialer
					return d.DialContext(ctx, "unix", "/var/run/docker.sock")
				},
			},
		},
	}
}

// Lookup fills container and parent fields. A miss is reported as host.
func (c *Cache) Lookup(pid, ppid uint32, cgroup uint64) Info {
	info := Info{ContainerID: "host", ContainerName: "host", ParentComm: readComm(ppid), Exe: readExe(pid)}
	id, name, ok := c.container(pid, cgroup)
	if !ok {
		return info
	}
	info.InContainer = true
	info.ContainerID = id
	info.ContainerName = name
	return info
}

// Evict drops the pid entry. The cgroup entry stays so a late event can still be named.
func (c *Cache) Evict(pid uint32) {
	c.mu.Lock()
	delete(c.byPID, pid)
	c.mu.Unlock()
}

func (c *Cache) container(pid uint32, cgroup uint64) (string, string, bool) {
	c.mu.Lock()
	if hit, ok := c.byPID[pid]; ok {
		c.mu.Unlock()
		return hit.id, hit.name, hit.id != ""
	}
	c.mu.Unlock()

	id := ContainerID(readFile(fmt.Sprintf("/proc/%d/cgroup", pid)))
	if id == "" {
		c.mu.Lock()
		hit, ok := c.byCgroup[cgroup]
		if ok && hit.id != "" {
			c.byPID[pid] = hit
			c.mu.Unlock()
			return hit.id, hit.name, true
		}
		// Remember host tasks so the next event does not read /proc again.
		c.byPID[pid] = cached{}
		c.mu.Unlock()
		return "", "", false
	}

	name := c.dockerName(id)
	hit := cached{id: id, name: name}
	c.mu.Lock()
	c.byPID[pid] = hit
	if cgroup != 0 {
		c.byCgroup[cgroup] = hit
	}
	c.mu.Unlock()
	return id, name, true
}

func (c *Cache) dockerName(id string) string {
	req, err := http.NewRequest(http.MethodGet, "http://docker/containers/"+id+"/json", nil)
	if err != nil {
		return shortID(id)
	}
	res, err := c.client.Do(req)
	if err != nil {
		return shortID(id)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return shortID(id)
	}
	var body struct {
		Name string `json:"Name"`
	}
	if err := json.NewDecoder(res.Body).Decode(&body); err != nil {
		return shortID(id)
	}
	name := strings.TrimPrefix(body.Name, "/")
	if name == "" {
		return shortID(id)
	}
	return name
}

func shortID(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}

// ContainerID returns a 64-hex container id from a /proc cgroup file.
// Docker Desktop on this machine uses a path segment that is only the id.
func ContainerID(text string) string {
	for _, line := range strings.Split(text, "\n") {
		for _, part := range strings.FieldsFunc(line, func(r rune) bool {
			return r == '/' || r == ' '
		}) {
			part = strings.TrimSuffix(part, ".scope")
			for _, prefix := range []string{"docker-", "cri-containerd-", "crio-", "libpod-"} {
				part = strings.TrimPrefix(part, prefix)
			}
			if idExact.MatchString(part) {
				return part
			}
		}
	}
	return ""
}

func readComm(pid uint32) string {
	if pid == 0 {
		return ""
	}
	b := readFile(fmt.Sprintf("/proc/%d/comm", pid))
	return strings.TrimSpace(b)
}

func readExe(pid uint32) string {
	if pid == 0 {
		return ""
	}
	p, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
	if err != nil {
		return ""
	}
	return p
}

func readFile(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return string(b)
}

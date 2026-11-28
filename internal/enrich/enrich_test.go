package enrich

import "testing"

func TestContainerID(t *testing.T) {
	id := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"docker scope", "0::/system.slice/docker-" + id + ".scope\n", id},
		{"docker path", "0::/docker/" + id + "\n", id},
		{"desktop", "0::/../" + id + "\n", id},
		{"containerd", "0::/system.slice/containerd.service/kubepods/" + id + "\n", id},
		{"host", "0::/user.slice/user-501.slice/session-1.scope\n", ""},
		{"empty", "", ""},
		{"short hex ignored", "0::/docker/abc\n", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ContainerID(tc.in); got != tc.want {
				t.Fatalf("got %q want %q", got, tc.want)
			}
		})
	}
}

func TestEvict(t *testing.T) {
	c := New()
	c.byPID[10] = cached{id: "abc", name: "web"}
	c.Evict(10)
	c.mu.Lock()
	_, ok := c.byPID[10]
	c.mu.Unlock()
	if ok {
		t.Fatal("pid entry still present")
	}
}

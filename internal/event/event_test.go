package event

import (
	"testing"
	"unsafe"
)

func TestRawSize(t *testing.T) {
	const want = 352
	if got := unsafe.Sizeof(Raw{}); got != want {
		t.Fatalf("sizeof Raw = %d, struct event is %d bytes", got, want)
	}
}

func TestCStringStopsAtZero(t *testing.T) {
	r := Raw{}
	copy(r.Comm[:], []byte{'s', 'h'})
	if got := r.CommString(); got != "sh" {
		t.Fatalf("comm %q", got)
	}
	copy(r.Path[:], []byte("/bin/true"))
	if got := r.PathString(); got != "/bin/true" {
		t.Fatalf("path %q", got)
	}
}

func TestIP(t *testing.T) {
	r := Raw{Family: 2}
	r.Addr[0], r.Addr[1], r.Addr[2], r.Addr[3] = 127, 0, 0, 1
	if got := r.IP().String(); got != "127.0.0.1" {
		t.Fatalf("ip %s", got)
	}
	if (Raw{}).IP() != nil {
		t.Fatal("empty family should have no address")
	}
}

func TestTypeName(t *testing.T) {
	if TypeName(TypeExec) != "exec" || TypeName(99) != "unknown" {
		t.Fatal("type name")
	}
}

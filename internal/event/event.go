package event

import "net"

const Version uint32 = 1

const (
	TypeExec    uint32 = 1
	TypeConnect uint32 = 2
	TypeOpen    uint32 = 3
	TypeSetuid  uint32 = 4
	TypeExit    uint32 = 5
)

// Raw matches struct event in bpf/event.h. The pad field keeps C and Go aligned.
type Raw struct {
	Version  uint32
	Type     uint32
	Pid      uint32
	Ppid     uint32
	Uid      uint32
	Gid      uint32
	Flags    uint32
	NewUID   uint32
	ExitCode uint32
	Family   uint32
	Port     uint32
	Pad      uint32
	CgroupID uint64
	KtimeNS  uint64
	Addr     [16]byte
	Comm     [16]byte
	Path     [256]byte
}

func (r Raw) CommString() string {
	return cstring(r.Comm[:])
}

func (r Raw) PathString() string {
	return cstring(r.Path[:])
}

func (r Raw) IP() net.IP {
	if r.Family == 2 {
		ip := make(net.IP, 4)
		copy(ip, r.Addr[:4])
		return ip
	}
	if r.Family == 10 {
		ip := make(net.IP, 16)
		copy(ip, r.Addr[:])
		return ip
	}
	return nil
}

func TypeName(t uint32) string {
	switch t {
	case TypeExec:
		return "exec"
	case TypeConnect:
		return "connect"
	case TypeOpen:
		return "open"
	case TypeSetuid:
		return "setuid"
	case TypeExit:
		return "exit"
	default:
		return "unknown"
	}
}

func cstring(b []byte) string {
	n := 0
	for n < len(b) && b[n] != 0 {
		n++
	}
	return string(b[:n])
}

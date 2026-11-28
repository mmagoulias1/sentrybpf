//go:build linux

package loader

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"

	"github.com/mmagoulias1/sentrybpf/internal/event"
)

// Program is one loaded sentrybpf object and the links holding it in the kernel.
type Program struct {
	objs   sentryObjects
	links  []link.Link
	reader *ringbuf.Reader
}

func Open() (*Program, error) {
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("memlock: %w", err)
	}

	p := &Program{}
	if err := loadSentryObjects(&p.objs, nil); err != nil {
		return nil, fmt.Errorf("load: %w", err)
	}

	attach := []struct {
		group string
		name  string
		prog  *ebpf.Program
	}{
		{"syscalls", "sys_enter_execve", p.objs.HandleExecve},
		{"syscalls", "sys_enter_execveat", p.objs.HandleExecveat},
		{"syscalls", "sys_enter_connect", p.objs.HandleConnect},
		{"syscalls", "sys_enter_openat", p.objs.HandleOpenat},
		{"syscalls", "sys_enter_setuid", p.objs.HandleSetuid},
		{"sched", "sched_process_exit", p.objs.HandleExit},
	}
	for _, a := range attach {
		l, err := link.Tracepoint(a.group, a.name, a.prog, nil)
		if err != nil {
			p.Close()
			return nil, fmt.Errorf("attach %s/%s: %w", a.group, a.name, err)
		}
		p.links = append(p.links, l)
	}

	rd, err := ringbuf.NewReader(p.objs.Events)
	if err != nil {
		p.Close()
		return nil, fmt.Errorf("ringbuf: %w", err)
	}
	p.reader = rd
	return p, nil
}

func (p *Program) Close() {
	if p.reader != nil {
		p.reader.Close()
	}
	for _, l := range p.links {
		l.Close()
	}
	p.objs.Close()
}

func (p *Program) SetReadDeadline(t time.Time) {
	p.reader.SetDeadline(t)
}

func (p *Program) Read() (event.Raw, error) {
	var rec ringbuf.Record
	if err := p.reader.ReadInto(&rec); err != nil {
		return event.Raw{}, err
	}
	var raw event.Raw
	if err := binary.Read(bytes.NewReader(rec.RawSample), binary.LittleEndian, &raw); err != nil {
		return event.Raw{}, fmt.Errorf("decode: %w", err)
	}
	if raw.Version != event.Version {
		return event.Raw{}, fmt.Errorf("event version %d, want %d", raw.Version, event.Version)
	}
	return raw, nil
}

// Dropped is the number of events the probe could not reserve.
func (p *Program) Dropped() (uint64, error) {
	var key uint32
	var n uint64
	if err := p.objs.Dropped.Lookup(&key, &n); err != nil {
		return 0, err
	}
	return n, nil
}

func IsClosed(err error) bool {
	return errors.Is(err, os.ErrClosed)
}

func IsTimeout(err error) bool {
	return errors.Is(err, os.ErrDeadlineExceeded)
}

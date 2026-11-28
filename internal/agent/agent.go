//go:build linux

package agent

import (
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/mmagoulias1/sentrybpf/internal/alert"
	"github.com/mmagoulias1/sentrybpf/internal/enrich"
	"github.com/mmagoulias1/sentrybpf/internal/event"
	"github.com/mmagoulias1/sentrybpf/internal/loader"
	"github.com/mmagoulias1/sentrybpf/internal/rules"
)

// Options selects the rule file and where alerts and the final counters go.
type Options struct {
	RulesPath string
	Output    io.Writer
	Stats     io.Writer
}

// Stats is the counter line printed when the agent stops.
type Stats struct {
	Events  uint64
	Dropped uint64
	Alerts  int
}

// Run loads the probes and writes one JSON alert per matching event.
func Run(opt Options) (Stats, error) {
	set, err := rules.Load(opt.RulesPath)
	if err != nil {
		return Stats{}, err
	}
	if opt.Output == nil {
		opt.Output = os.Stdout
	}
	if opt.Stats == nil {
		opt.Stats = os.Stderr
	}

	prog, err := loader.Open()
	if err != nil {
		return Stats{}, err
	}
	defer prog.Close()

	cache := enrich.New()
	out := alert.NewWriter(opt.Output)
	sig := make(chan os.Signal, 4)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM, syscall.SIGUSR1)

	var stats Stats
	var reported uint64
	var traced int
	// A signal does not mean the ring is empty. Events already reserved
	// are still readable, and returning at once drops them.
	var stopAt time.Time
	for {
		select {
		case s := <-sig:
			if s == syscall.SIGUSR1 {
				n, err := prog.Dropped()
				if err != nil {
					return stats, err
				}
				stats.Dropped = n
				stats.Alerts = out.Count()
				fmt.Fprintf(opt.Stats, "snapshot events=%d dropped=%d alerts=%d\n", stats.Events, stats.Dropped, stats.Alerts)
				continue
			}
			if stopAt.IsZero() {
				stopAt = time.Now().Add(2 * time.Second)
			}
		default:
		}

		wait := 200 * time.Millisecond
		if !stopAt.IsZero() {
			wait = 50 * time.Millisecond
		}
		prog.SetReadDeadline(time.Now().Add(wait))
		raw, err := prog.Read()
		if err != nil {
			if loader.IsTimeout(err) {
				if !stopAt.IsZero() {
					return finish(prog, out, opt.Stats, stats)
				}
				n, derr := prog.Dropped()
				if derr != nil {
					return stats, derr
				}
				if n != reported {
					fmt.Fprintf(opt.Stats, "dropped=%d\n", n)
					reported = n
				}
				continue
			}
			if loader.IsClosed(err) {
				stats.Alerts = out.Count()
				return stats, nil
			}
			return stats, err
		}

		stats.Events++
		if os.Getenv("SENTRY_TRACE") == "1" && raw.Type == event.TypeExec {
			traced++
			path := raw.PathString()
			if traced <= 15 || strings.Contains(path, "tmp") || strings.Contains(path, "shm") || strings.Contains(path, "sentry") || strings.Contains(path, "python") {
				fmt.Fprintf(opt.Stats, "exec comm=%q path=%q\n", raw.CommString(), path)
			}
		}
		info := cache.Lookup(raw.Pid, raw.Ppid, raw.CgroupID)
		if raw.Type == event.TypeExit {
			cache.Evict(raw.Pid)
		}
		ev := rules.Event{
			Type:        event.TypeName(raw.Type),
			Comm:        raw.CommString(),
			ParentComm:  info.ParentComm,
			Path:        raw.PathString(),
			Flags:       raw.Flags,
			Port:        raw.Port,
			Family:      raw.Family,
			Unspecified: unspecified(raw),
			UID:         raw.Uid,
			NewUID:      raw.NewUID,
			InContainer: info.InContainer,
		}
		hits := set.Match(ev)
		if len(hits) > 0 {
			latency := latencyNS(raw.KtimeNS)
			addr := ""
			if ip := raw.IP(); ip != nil {
				addr = ip.String()
			}
			var newUID *uint32
			if raw.Type == event.TypeSetuid {
				uid := raw.NewUID
				newUID = &uid
			}
			for _, hit := range hits {
				if err := out.Write(alert.Alert{
					Rule:          hit.Name,
					Severity:      hit.Severity,
					Description:   hit.Description,
					Event:         ev.Type,
					Pid:           raw.Pid,
					Ppid:          raw.Ppid,
					UID:           raw.Uid,
					Comm:          ev.Comm,
					ParentComm:    info.ParentComm,
					Exe:           info.Exe,
					Path:          ev.Path,
					Flags:         raw.Flags,
					Addr:          addr,
					Port:          raw.Port,
					NewUID:        newUID,
					ContainerID:   info.ContainerID,
					ContainerName: info.ContainerName,
					LatencyNS:     latency,
				}); err != nil {
					return stats, err
				}
			}
		}
		if !stopAt.IsZero() && time.Now().After(stopAt) {
			return finish(prog, out, opt.Stats, stats)
		}
	}
}

func finish(prog *loader.Program, out *alert.Writer, statsOut io.Writer, stats Stats) (Stats, error) {
	n, err := prog.Dropped()
	if err != nil {
		return stats, err
	}
	stats.Dropped = n
	stats.Alerts = out.Count()
	fmt.Fprintf(statsOut, "events=%d dropped=%d alerts=%d\n", stats.Events, stats.Dropped, stats.Alerts)
	return stats, nil
}

func unspecified(raw event.Raw) bool {
	if raw.Family == 2 {
		return raw.Addr[0]|raw.Addr[1]|raw.Addr[2]|raw.Addr[3] == 0
	}
	if raw.Family == 10 {
		for _, b := range raw.Addr {
			if b != 0 {
				return false
			}
		}
		return true
	}
	return false
}

func latencyNS(ktime uint64) int64 {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		return 0
	}
	now := ts.Sec*int64(time.Second) + ts.Nsec
	return now - int64(ktime)
}

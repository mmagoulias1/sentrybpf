package alert

import (
	"encoding/json"
	"io"
	"time"
)

// Alert is one JSON line.
type Alert struct {
	Time          string  `json:"time"`
	Rule          string  `json:"rule"`
	Severity      string  `json:"severity"`
	Description   string  `json:"description"`
	Event         string  `json:"event"`
	Pid           uint32  `json:"pid"`
	Ppid          uint32  `json:"ppid"`
	UID           uint32  `json:"uid"`
	Comm          string  `json:"comm"`
	ParentComm    string  `json:"parent_comm,omitempty"`
	Exe           string  `json:"exe,omitempty"`
	Path          string  `json:"path,omitempty"`
	Flags         uint32  `json:"flags,omitempty"`
	Addr          string  `json:"addr,omitempty"`
	Port          uint32  `json:"port,omitempty"`
	NewUID        *uint32 `json:"new_uid,omitempty"`
	ContainerID   string  `json:"container_id"`
	ContainerName string  `json:"container_name"`
	LatencyNS     int64   `json:"latency_ns"`
}

// Writer emits one JSON object per line.
type Writer struct {
	enc *json.Encoder
	n   int
}

func NewWriter(w io.Writer) *Writer {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	return &Writer{enc: enc}
}

func (w *Writer) Write(a Alert) error {
	if a.Time == "" {
		a.Time = time.Now().UTC().Format(time.RFC3339Nano)
	}
	if err := w.enc.Encode(a); err != nil {
		return err
	}
	w.n++
	return nil
}

func (w *Writer) Count() int {
	return w.n
}

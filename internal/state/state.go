// Package state keeps the current process table, with each process's
// detection results, and writes it to state.json after every scan.
//
// Viewers such as the GUI read state.json to draw a live process tree
// without connecting to the agent: the agent keeps no listening port, and
// the viewer never needs admin rights. The format is described in
// docs/schema.md.
package state

import (
	"encoding/json"
	"os"
	"sort"
	"sync"
	"time"

	"github.com/HPK13/proctrace/internal/event"
)

// Entry is one running process. It mirrors an event line (process,
// proctrace) so viewers can parse both with the same code.
type Entry struct {
	Process   event.Process  `json:"process"`
	RiskScore int            `json:"risk_score"`
	Proctrace event.Analysis `json:"proctrace"`
	FirstSeen time.Time      `json:"first_seen"` // when the agent first saw it
}

// Summary gives viewers totals without walking the whole list.
type Summary struct {
	Processes int `json:"processes"`
	Alerting  int `json:"alerting"` // processes with at least one detection
	MaxScore  int `json:"max_score"`
}

// State is the content of state.json.
type State struct {
	SchemaVersion int         `json:"schema_version"`
	GeneratedAt   time.Time   `json:"generated_at"`
	Agent         event.Agent `json:"agent"`
	Host          event.Host  `json:"host"`
	Collector     string      `json:"collector"`     // "snapshot" now, "etw" later
	ScanInterval  string      `json:"scan_interval"` // viewers treat a file older than ~3 intervals as stale
	Summary       Summary     `json:"summary"`
	Processes     []Entry     `json:"processes"` // sorted by PID
}

// Meta is the part of State that does not change between scans.
type Meta struct {
	Agent        event.Agent
	Host         event.Host
	Collector    string
	ScanInterval time.Duration
}

type key struct {
	pid   int
	start int64
}

func keyOf(p event.Process) key { return key{pid: p.PID, start: p.Start.UnixNano()} }

// Tracker holds the processes that are currently running.
type Tracker struct {
	mu   sync.Mutex
	live map[key]Entry
	now  func() time.Time
}

// NewTracker returns an empty Tracker.
func NewTracker() *Tracker {
	return &Tracker{live: map[key]Entry{}, now: time.Now}
}

// Observe records a process and its analysis. Call it with the same
// (already redacted) process that is written to the event log.
func (t *Tracker) Observe(p event.Process, dets []event.Detection, score int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.live[keyOf(p)] = Entry{
		Process:   p,
		RiskScore: score,
		Proctrace: event.NewAnalysis(p, dets),
		FirstSeen: t.now().UTC(),
	}
}

// Remove drops one process that has exited and returns what was recorded
// for it, so the caller can report how it was scored.
func (t *Tracker) Remove(p event.Process) (Entry, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	k := keyOf(p)
	e, ok := t.live[k]
	delete(t.live, k)
	return e, ok
}

// Prune drops every process that is not in alive (the latest scan).
func (t *Tracker) Prune(alive []event.Process) {
	keep := make(map[key]bool, len(alive))
	for _, p := range alive {
		keep[keyOf(p)] = true
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	for k := range t.live {
		if !keep[k] {
			delete(t.live, k)
		}
	}
}

// Snapshot returns the current state.
func (t *Tracker) Snapshot(m Meta) State {
	t.mu.Lock()
	entries := make([]Entry, 0, len(t.live))
	for _, e := range t.live {
		entries = append(entries, e)
	}
	t.mu.Unlock()

	sort.Slice(entries, func(i, j int) bool { return entries[i].Process.PID < entries[j].Process.PID })
	sum := Summary{Processes: len(entries)}
	for _, e := range entries {
		if len(e.Proctrace.Detections) > 0 {
			sum.Alerting++
		}
		sum.MaxScore = max(sum.MaxScore, e.RiskScore)
	}
	return State{
		SchemaVersion: event.SchemaVersion,
		GeneratedAt:   t.now().UTC(),
		Agent:         m.Agent,
		Host:          m.Host,
		Collector:     m.Collector,
		ScanInterval:  m.ScanInterval.String(),
		Summary:       sum,
		Processes:     entries,
	}
}

// Write saves s to path atomically: it writes path+".tmp" and renames it
// over path, so a reader never sees a half-written file. On Windows the
// rename fails while a reader holds the file open; the caller simply tries
// again after the next scan.
func Write(path string, s State) error {
	data, err := json.Marshal(s)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

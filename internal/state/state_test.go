package state

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/HPK13/proctrace/internal/event"
)

func TestTrackerObservePruneSnapshot(t *testing.T) {
	t0 := time.Date(2026, 11, 26, 3, 0, 0, 0, time.UTC)
	tr := NewTracker()
	tr.now = func() time.Time { return t0 }

	a := event.Process{PID: 20, Name: "a.exe", Start: t0}
	b := event.Process{PID: 10, Name: "b.exe", Start: t0}
	tr.Observe(a, nil, 0)
	tr.Observe(b, []event.Detection{{RuleID: "PT-W005", Score: 70}}, 70)

	s := tr.Snapshot(Meta{Collector: "snapshot", ScanInterval: 2 * time.Second})
	if s.SchemaVersion != event.SchemaVersion || s.Collector != "snapshot" || s.ScanInterval != "2s" {
		t.Fatalf("header = %+v", s)
	}
	if s.Summary != (Summary{Processes: 2, Alerting: 1, MaxScore: 70}) {
		t.Fatalf("summary = %+v", s.Summary)
	}
	if s.Processes[0].Process.PID != 10 { // sorted by PID
		t.Fatalf("not sorted: %d first", s.Processes[0].Process.PID)
	}

	// b exits; a PID-reused process with a different start time is new.
	reused := event.Process{PID: 20, Name: "other.exe", Start: t0.Add(time.Minute)}
	tr.Prune([]event.Process{reused})
	if got := tr.Snapshot(Meta{}).Summary.Processes; got != 0 {
		t.Fatalf("after prune: %d processes, want 0", got)
	}
}

func TestWriteIsAtomicAndValid(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	tr := NewTracker()
	tr.Observe(event.Process{PID: 4, Name: "System"}, nil, 0)
	for i := 0; i < 2; i++ { // second write replaces the first
		if err := Write(path, tr.Snapshot(Meta{})); err != nil {
			t.Fatal(err)
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var s State
	if err := json.Unmarshal(data, &s); err != nil {
		t.Fatalf("state.json is not valid JSON: %v", err)
	}
	if len(s.Processes) != 1 || s.Processes[0].Process.Name != "System" {
		t.Fatalf("round trip: %+v", s.Processes)
	}
	if _, err := os.Stat(path + ".tmp"); !os.IsNotExist(err) {
		t.Fatal("temporary file left behind")
	}
}

func TestTrackerRemove(t *testing.T) {
	tr := NewTracker()
	p := event.Process{PID: 5, Name: "a.exe"}
	tr.Observe(p, []event.Detection{{RuleID: "PT-W013"}}, 30)
	e, ok := tr.Remove(p)
	if !ok || e.RiskScore != 30 {
		t.Fatalf("Remove = %+v, %v", e, ok)
	}
	if _, ok := tr.Remove(p); ok {
		t.Fatal("removed twice")
	}
}

package collector

import (
	"context"
	"testing"
	"time"

	"github.com/HPK13/proctrace/internal/event"
)

func TestSnapshotEmitsOnlyNewProcesses(t *testing.T) {
	t0 := time.Now()
	scans := [][]event.Process{
		{{PID: 1, Name: "init", Start: t0}},
		{{PID: 1, Name: "init", Start: t0}, {PID: 2, PPID: 1, Name: "child", Start: t0.Add(time.Second)}},
	}
	calls := 0
	ctx, cancel := context.WithCancel(context.Background())
	s := &Snapshot{Interval: time.Millisecond, list: func() ([]event.Process, error) {
		i := calls
		if i >= len(scans) {
			i = len(scans) - 1
			cancel()
		}
		calls++
		return scans[i], nil
	}}

	type got struct {
		name    string
		initial bool
		parent  string
	}
	var out []got
	if err := s.Run(ctx, func(p event.Process, initial bool) {
		parent := ""
		if p.Parent != nil {
			parent = p.Parent.Name
		}
		out = append(out, got{p.Name, initial, parent})
	}); err != nil {
		t.Fatal(err)
	}

	want := []got{{"init", true, ""}, {"child", false, "init"}}
	if len(out) != len(want) {
		t.Fatalf("emitted %v, want %v", out, want)
	}
	for i := range want {
		if out[i] != want[i] {
			t.Fatalf("emit %d = %+v, want %+v", i, out[i], want[i])
		}
	}
}

func TestSnapshotOnScanSeesEveryProcess(t *testing.T) {
	scan := []event.Process{{PID: 1, Name: "init"}, {PID: 2, PPID: 1, Name: "child"}}
	ctx, cancel := context.WithCancel(context.Background())
	var sizes []int
	s := &Snapshot{
		Interval: time.Millisecond,
		Hooks: Hooks{OnScan: func(all []event.Process) {
			sizes = append(sizes, len(all))
			if len(sizes) == 2 {
				cancel()
			}
		}},
		list: func() ([]event.Process, error) { return scan, nil },
	}
	if err := s.Run(ctx, func(event.Process, bool) {}); err != nil {
		t.Fatal(err)
	}
	// Both scans report the full table, although only the first emits.
	if len(sizes) < 2 || sizes[0] != 2 || sizes[1] != 2 {
		t.Fatalf("OnScan sizes = %v, want [2 2]", sizes)
	}
}

func TestSnapshotOnExit(t *testing.T) {
	t0 := time.Now()
	scans := [][]event.Process{
		{{PID: 1, Name: "init", Start: t0}, {PID: 2, Name: "short", Start: t0}},
		{{PID: 1, Name: "init", Start: t0}},
	}
	calls := 0
	var exited []string
	ctx, cancel := context.WithCancel(context.Background())
	s := &Snapshot{
		Interval: time.Millisecond,
		Hooks:    Hooks{OnExit: func(p event.Process) { exited = append(exited, p.Name) }},
		list: func() ([]event.Process, error) {
			i := min(calls, len(scans)-1)
			if calls++; calls > len(scans) {
				cancel()
			}
			return scans[i], nil
		},
	}
	if err := s.Run(ctx, func(event.Process, bool) {}); err != nil {
		t.Fatal(err)
	}
	if len(exited) != 1 || exited[0] != "short" {
		t.Fatalf("exited = %v, want [short]", exited)
	}
}

func TestNewFallsBackToSnapshot(t *testing.T) {
	// ETW is unavailable here (not elevated Windows), so auto must fall back.
	c, kind, err := New(KindAuto, time.Second, Hooks{})
	if err != nil || c == nil {
		t.Fatalf("New(auto) = %v, %q, %v", c, kind, err)
	}
	if _, _, err := New("bogus", time.Second, Hooks{}); err == nil {
		t.Fatal("unknown collector accepted")
	}
}

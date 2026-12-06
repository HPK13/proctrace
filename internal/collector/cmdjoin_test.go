package collector

import (
	"testing"
	"time"

	"github.com/HPK13/proctrace/internal/event"
)

var t0 = time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)

func newTestJoiner() *cmdJoiner { return newCmdJoiner(300*time.Millisecond, 10*time.Second) }

func TestKernelLineBeforeStart(t *testing.T) {
	j := newTestJoiner()
	if _, ok := j.line(10, 5, `schtasks /create /tn x`, t0); ok {
		t.Fatal("nothing was waiting")
	}
	p, ok := j.start(event.Process{PID: 10, PPID: 5}, t0.Add(time.Millisecond))
	if !ok || p.CommandLine != `schtasks /create /tn x` || p.CommandLineSource != CmdFromKernel {
		t.Fatalf("got %+v, %v", p, ok)
	}
	if len(j.lines) != 0 {
		t.Error("line not consumed")
	}
}

func TestStartWaitsForKernelLine(t *testing.T) {
	j := newTestJoiner()
	if _, ok := j.start(event.Process{PID: 10, PPID: 5}, t0); ok {
		t.Fatal("start without a command line should wait")
	}
	p, ok := j.line(10, 5, `reg add HKCU\...\Run`, t0.Add(20*time.Millisecond))
	if !ok || p.PID != 10 || p.CommandLineSource != CmdFromKernel {
		t.Fatalf("got %+v, %v", p, ok)
	}
	if len(j.pending) != 0 || len(j.lines) != 0 {
		t.Error("state left behind")
	}
}

func TestKernelLinePreferredOverProcess(t *testing.T) {
	j := newTestJoiner()
	j.line(10, 5, "original command", t0)
	p, ok := j.start(event.Process{PID: 10, PPID: 5, CommandLine: "rewritten later", CommandLineSource: CmdFromProcess}, t0)
	if !ok || p.CommandLine != "original command" || p.CommandLineSource != CmdFromKernel {
		t.Fatalf("got %+v", p)
	}
}

func TestStartWithProcessLineDoesNotWait(t *testing.T) {
	j := newTestJoiner()
	p, ok := j.start(event.Process{PID: 10, PPID: 5, CommandLine: "x.exe", CommandLineSource: CmdFromProcess}, t0)
	if !ok || p.CommandLineSource != CmdFromProcess {
		t.Fatalf("got %+v, %v", p, ok)
	}
	// A late kernel line must not resurrect or duplicate the process.
	if _, ok := j.line(10, 5, "x.exe", t0.Add(time.Millisecond)); ok {
		t.Error("late kernel line produced a second start")
	}
}

func TestPIDReuseNeedsMatchingParent(t *testing.T) {
	j := newTestJoiner()
	j.line(10, 5, "old process", t0)
	if _, ok := j.start(event.Process{PID: 10, PPID: 99}, t0); ok {
		t.Fatal("line from another parent was applied")
	}
	if _, ok := j.line(10, 77, "third process", t0); ok {
		t.Fatal("waiting start took a line from another parent")
	}
	got := j.expired(t0.Add(time.Second))
	if len(got) != 1 || got[0].CommandLine != "" {
		t.Fatalf("expired: %+v", got)
	}
}

func TestStaleLineIgnored(t *testing.T) {
	j := newTestJoiner()
	j.line(10, 5, "long ago", t0)
	if p, ok := j.start(event.Process{PID: 10, PPID: 5, CommandLine: "now"}, t0.Add(time.Minute)); !ok || p.CommandLine != "now" {
		t.Fatalf("got %+v", p)
	}
}

func TestWaitRunsOut(t *testing.T) {
	j := newTestJoiner()
	j.start(event.Process{PID: 10, PPID: 5}, t0)
	if got := j.expired(t0.Add(100 * time.Millisecond)); len(got) != 0 {
		t.Fatalf("released early: %+v", got)
	}
	got := j.expired(t0.Add(300 * time.Millisecond))
	if len(got) != 1 || got[0].PID != 10 || got[0].CommandLineSource != "" {
		t.Fatalf("got %+v", got)
	}
}

func TestReleaseOnExit(t *testing.T) {
	j := newTestJoiner()
	j.start(event.Process{PID: 10, PPID: 5}, t0)
	p, ok := j.release(10)
	if !ok || p.PID != 10 {
		t.Fatalf("got %+v, %v", p, ok)
	}
	if _, ok := j.release(10); ok {
		t.Error("released twice")
	}
}

func TestUnclaimedLinesForgotten(t *testing.T) {
	j := newTestJoiner()
	j.line(10, 5, "x", t0)
	j.expired(t0.Add(11 * time.Second))
	if len(j.lines) != 0 {
		t.Error("old kernel line kept")
	}
}

func TestEmptyKernelLineKeepsProcessLine(t *testing.T) {
	j := newTestJoiner()
	j.line(10, 5, "", t0)
	p, _ := j.start(event.Process{PID: 10, PPID: 5, CommandLine: "x.exe", CommandLineSource: CmdFromProcess}, t0)
	if p.CommandLine != "x.exe" || p.CommandLineSource != CmdFromProcess {
		t.Fatalf("got %+v", p)
	}
}

func TestNoWaitWhenDisabled(t *testing.T) {
	j := newCmdJoiner(0, 10*time.Second)
	if _, ok := j.start(event.Process{PID: 10, PPID: 5}, t0); !ok {
		t.Fatal("with no kernel lines available, starts must not wait")
	}
}

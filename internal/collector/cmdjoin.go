package collector

import (
	"time"

	"github.com/HPK13/proctrace/internal/event"
)

// Command-line sources, written as proctrace.command_line_source.
const (
	CmdFromKernel  = "kernel"  // recorded by the kernel when the process was created
	CmdFromProcess = "process" // read from the running process afterwards
)

// cmdJoiner pairs process starts with command lines that arrive as
// separate kernel events. The ETW start event of Microsoft-Windows-Kernel-
// Process has no command line; the kernel's own process event does, but
// the two are delivered independently and in either order.
//
// The kernel's copy is preferred: it is what was passed to CreateProcess,
// and it exists even for processes that exit within milliseconds, before
// their command line can be read from them.
type cmdJoiner struct {
	wait    time.Duration // how long a start without a command line waits for the kernel's
	keep    time.Duration // how long an unmatched kernel command line is kept
	lines   map[int]kernelLine
	pending map[int]pendingStart
}

type kernelLine struct {
	ppid int
	cmd  string
	at   time.Time
}

type pendingStart struct {
	p        event.Process
	deadline time.Time
}

func newCmdJoiner(wait, keep time.Duration) *cmdJoiner {
	return &cmdJoiner{wait: wait, keep: keep, lines: map[int]kernelLine{}, pending: map[int]pendingStart{}}
}

// matches reports whether a kernel line belongs to process p. PIDs are
// reused, so the claimed parent must agree too (both events report the
// same, possibly spoofed, parent).
func (l kernelLine) matches(p event.Process) bool {
	return l.ppid == p.PPID
}

// line records a kernel command line. If a start is waiting for it, that
// process is returned, completed, and must be emitted now.
func (j *cmdJoiner) line(pid, ppid int, cmd string, now time.Time) (event.Process, bool) {
	l := kernelLine{ppid: ppid, cmd: cmd, at: now}
	if ps, ok := j.pending[pid]; ok && l.matches(ps.p) {
		delete(j.pending, pid)
		apply(&ps.p, l)
		return ps.p, true
	}
	j.lines[pid] = l
	return event.Process{}, false
}

// start handles a new process. It returns the process and true when it
// can be emitted now; false means it is held until its kernel command line
// arrives, it exits, or the wait runs out (see release and expired).
func (j *cmdJoiner) start(p event.Process, now time.Time) (event.Process, bool) {
	if l, ok := j.lines[p.PID]; ok {
		delete(j.lines, p.PID)
		if l.matches(p) && now.Sub(l.at) <= j.keep {
			apply(&p, l)
			return p, true
		}
	}
	if p.CommandLine != "" || j.wait <= 0 {
		return p, true
	}
	j.pending[p.PID] = pendingStart{p: p, deadline: now.Add(j.wait)}
	return event.Process{}, false
}

// release returns a held start, for example because the process exited
// and its start must be emitted before the exit is handled.
func (j *cmdJoiner) release(pid int) (event.Process, bool) {
	ps, ok := j.pending[pid]
	if ok {
		delete(j.pending, pid)
	}
	return ps.p, ok
}

// expired returns held starts whose wait is over, and forgets kernel lines
// that no start claimed.
func (j *cmdJoiner) expired(now time.Time) []event.Process {
	var out []event.Process
	for pid, ps := range j.pending {
		if !now.Before(ps.deadline) {
			out = append(out, ps.p)
			delete(j.pending, pid)
		}
	}
	for pid, l := range j.lines {
		if now.Sub(l.at) > j.keep {
			delete(j.lines, pid)
		}
	}
	return out
}

func apply(p *event.Process, l kernelLine) {
	if l.cmd == "" {
		return
	}
	p.CommandLine = l.cmd
	p.CommandLineSource = CmdFromKernel
}

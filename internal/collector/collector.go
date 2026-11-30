package collector

import (
	"fmt"
	"log"
	"time"

	"github.com/HPK13/proctrace/internal/event"
)

// Collector kinds, as used by the "collector" setting.
const (
	KindAuto     = "auto"     // ETW when available, otherwise snapshot
	KindETW      = "etw"      // ETW only; fail if it cannot start
	KindSnapshot = "snapshot" // polling only
)

// ETWSessionName names the ETW trace session. The service uses "proctrace"
// and console runs "proctrace-console", so the two never collide: on start,
// a session with the same name is assumed to be left over from a crash and
// is stopped.
var ETWSessionName = "proctrace"

// Hooks are optional callbacks a collector makes besides emit.
type Hooks struct {
	// OnScan is called periodically (after every scan, or every Interval
	// for ETW) with every process currently running. The state tracker
	// uses it to keep state.json complete and current.
	OnScan func(all []event.Process)

	// OnExit is called when a process has exited. The ETW collector sets
	// p.End and p.ExitCode; the snapshot collector only notices the process
	// is gone and leaves them empty.
	OnExit func(p event.Process)
}

// New returns the collector for kind and its name ("etw" or "snapshot").
// In auto mode, an ETW collector that cannot start (not Windows, not
// elevated, session limit) falls back to snapshot with a log message.
func New(kind string, interval time.Duration, hooks Hooks) (Collector, string, error) {
	switch kind {
	case KindSnapshot:
		s := NewSnapshot(interval)
		s.Hooks = hooks
		return s, KindSnapshot, nil
	case KindETW, KindAuto, "":
		e, err := newETW(interval, hooks)
		if err == nil {
			return e, KindETW, nil
		}
		if kind == KindETW {
			return nil, "", fmt.Errorf("ETW collector: %w", err)
		}
		log.Printf("ETW collector unavailable (%v); using snapshot polling every %s", err, interval)
		s := NewSnapshot(interval)
		s.Hooks = hooks
		return s, KindSnapshot, nil
	default:
		return nil, "", fmt.Errorf("unknown collector %q", kind)
	}
}

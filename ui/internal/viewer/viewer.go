// Package viewer reads what the proctrace agent writes (state.json and
// events.jsonl, see docs/schema.md) and turns it into the views the GUI
// shows. It uses only the standard library so it can be tested anywhere;
// the Wails app is a thin layer on top.
//
// Everything in these files was written by the agent from process data,
// which attackers can influence (process names, command lines). The GUI
// must treat every string here as untrusted text, never as HTML.
package viewer

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path/filepath"
	"sort"
	"time"
)

// SupportedSchema is the newest output schema this viewer understands.
const SupportedSchema = 1

// Status values for Status.State.
const (
	StateOnline  = "online"  // fresh state.json
	StateStale   = "stale"   // state.json exists but the agent stopped updating it
	StateMissing = "missing" // no state.json in the data folder
	StateDenied  = "denied"  // Windows refused access to the data folder
	StateError   = "error"   // unreadable or invalid
)

// Detection is one rule match (schema: proctrace.detections[]).
type Detection struct {
	RuleID   string   `json:"rule_id"`
	Title    string   `json:"title"`
	Severity string   `json:"severity"`
	Score    int      `json:"score"`
	Attack   []string `json:"attack,omitempty"`
	Reason   string   `json:"reason"`
}

// Raw schema types: only the fields the viewer uses.
type rawProcess struct {
	PID         int       `json:"pid"`
	Name        string    `json:"name"`
	Executable  string    `json:"executable"`
	CommandLine string    `json:"command_line"`
	Start       time.Time `json:"start"`
	End         time.Time `json:"end"`
	ExitCode    *int      `json:"exit_code"`
	Hash        *struct {
		SHA256 string `json:"sha256"`
	} `json:"hash"`
	PE *struct {
		OriginalFileName string `json:"original_file_name"`
	} `json:"pe"`
	Parent *struct {
		PID  int    `json:"pid"`
		Name string `json:"name"`
	} `json:"parent"`
}

type rawAnalysis struct {
	SchemaVersion int         `json:"schema_version"`
	ParentStatus  string      `json:"parent_status"`
	Detections    []Detection `json:"detections"`
	CreatorPID    int         `json:"creator_pid"`
	CreatorName   string      `json:"creator_name"`
	CreatorPath   string      `json:"creator_executable"`
	CmdSource     string      `json:"command_line_source"`
}

type rawEntry struct {
	Process   rawProcess  `json:"process"`
	RiskScore int         `json:"risk_score"`
	Proctrace rawAnalysis `json:"proctrace"`
	FirstSeen time.Time   `json:"first_seen"`
}

type rawState struct {
	SchemaVersion int       `json:"schema_version"`
	GeneratedAt   time.Time `json:"generated_at"`
	Agent         struct {
		Version string `json:"version"`
	} `json:"agent"`
	Host struct {
		Hostname string `json:"hostname"`
	} `json:"host"`
	Collector    string     `json:"collector"`
	ScanInterval string     `json:"scan_interval"`
	Summary      Summary    `json:"summary"`
	Processes    []rawEntry `json:"processes"`
}

// Summary mirrors state.json's summary block.
type Summary struct {
	Processes int `json:"processes"`
	Alerting  int `json:"alerting"`
	MaxScore  int `json:"max_score"`
}

// Status says whether the agent's data could be read and is current.
type Status struct {
	State         string  `json:"state"`
	Message       string  `json:"message"`
	DataDir       string  `json:"dataDir"`
	AgeSeconds    float64 `json:"ageSeconds"`
	Collector     string  `json:"collector"`
	Host          string  `json:"host"`
	AgentVersion  string  `json:"agentVersion"`
	SchemaWarning string  `json:"schemaWarning,omitempty"`
}

// Proc is one process as the GUI shows it.
type Proc struct {
	PID          int         `json:"pid"`
	PPID         int         `json:"ppid"`        // verified parent shown in the tree, or 0 (root)
	ClaimedPPID  int         `json:"claimedPpid"` // parent PID the OS reports
	ParentName   string      `json:"parentName"`
	ParentStatus string      `json:"parentStatus"`
	Name         string      `json:"name"`
	Path         string      `json:"path"`
	CommandLine  string      `json:"commandLine"`
	CmdSource    string      `json:"commandLineSource"` // "kernel", "process" or "" (see docs/schema.md)
	OriginalName string      `json:"originalName"`
	SHA256       string      `json:"sha256"`
	Start        time.Time   `json:"start"`
	FirstSeen    time.Time   `json:"firstSeen"`
	Score        int         `json:"score"`
	Detections   []Detection `json:"detections"`
	CreatorPID   int         `json:"creatorPid"`
	CreatorName  string      `json:"creatorName"`
	CreatorPath  string      `json:"creatorPath"`
	Spoofed      bool        `json:"spoofed"` // real creator differs from the claimed parent
}

// isSpoofed reports whether ETW saw a creator other than the claimed parent.
// PIDs 0 and 4 (Idle, System) are skipped: the kernel creates early
// processes such as smss.exe itself.
func isSpoofed(creatorPID, claimedPPID int) bool {
	return creatorPID > 4 && claimedPPID > 0 && creatorPID != claimedPPID
}

// Snapshot is what the GUI polls for the process tree.
type Snapshot struct {
	Status    Status  `json:"status"`
	Summary   Summary `json:"summary"`
	Processes []Proc  `json:"processes"`
}

// stalePeriods is how many scan intervals without an update mean the
// agent has stopped.
const stalePeriods = 3

// ReadState reads state.json from dataDir.
func ReadState(dataDir string, now time.Time) Snapshot {
	snap := Snapshot{Status: Status{DataDir: dataDir}, Processes: []Proc{}}
	path := filepath.Join(dataDir, "state.json")

	var st rawState
	var err error
	for attempt := 0; attempt < 2; attempt++ { // a reader can race an update; retry once
		var data []byte
		if data, err = readFile(path); err == nil {
			if err = json.Unmarshal(data, &st); err == nil {
				break
			}
			err = fmt.Errorf("state.json is not valid JSON: %w", err)
		}
		if !retryable(err) {
			break
		}
		time.Sleep(150 * time.Millisecond)
	}
	if err != nil {
		snap.Status.State, snap.Status.Message = describeReadError(err, dataDir, "state.json")
		return snap
	}

	snap.Status.Collector = st.Collector
	snap.Status.Host = st.Host.Hostname
	snap.Status.AgentVersion = st.Agent.Version
	if st.SchemaVersion > SupportedSchema {
		snap.Status.SchemaWarning = fmt.Sprintf("The agent writes schema version %d; this viewer understands version %d. Some details may be missing; update proctrace-ui.", st.SchemaVersion, SupportedSchema)
	}
	snap.Status.AgeSeconds = now.Sub(st.GeneratedAt).Seconds()
	interval, perr := time.ParseDuration(st.ScanInterval)
	if perr != nil || interval <= 0 {
		interval = 2 * time.Second
	}
	if limit := max(stalePeriods*interval, 6*time.Second); now.Sub(st.GeneratedAt) > limit {
		snap.Status.State = StateStale
		snap.Status.Message = fmt.Sprintf("The agent stopped updating %s ago, so this list is out of date. Check it with \"proctrace status\" and start it with \"proctrace start\".",
			now.Sub(st.GeneratedAt).Round(time.Second))
	} else {
		snap.Status.State = StateOnline
	}

	snap.Summary = st.Summary
	snap.Processes = buildProcs(st.Processes)
	return snap
}

// buildProcs flattens state entries and links each to its parent for the
// tree. A parent that was not verified (exited, PID reused) is not linked,
// so the process appears as a root rather than under the wrong parent.
func buildProcs(entries []rawEntry) []Proc {
	present := make(map[int]bool, len(entries))
	for _, e := range entries {
		present[e.Process.PID] = true
	}
	out := make([]Proc, 0, len(entries))
	for _, e := range entries {
		p := e.Process
		v := Proc{
			PID:          p.PID,
			Name:         p.Name,
			Path:         p.Executable,
			CommandLine:  p.CommandLine,
			CmdSource:    e.Proctrace.CmdSource,
			Start:        p.Start,
			FirstSeen:    e.FirstSeen,
			Score:        e.RiskScore,
			Detections:   e.Proctrace.Detections,
			ParentStatus: e.Proctrace.ParentStatus,
			CreatorPID:   e.Proctrace.CreatorPID,
			CreatorName:  e.Proctrace.CreatorName,
			CreatorPath:  e.Proctrace.CreatorPath,
		}
		if v.Detections == nil {
			v.Detections = []Detection{}
		}
		if p.Hash != nil {
			v.SHA256 = p.Hash.SHA256
		}
		if p.PE != nil {
			v.OriginalName = p.PE.OriginalFileName
		}
		if p.Parent != nil {
			v.ClaimedPPID, v.ParentName = p.Parent.PID, p.Parent.Name
			if v.ParentStatus == "verified" && present[p.Parent.PID] && p.Parent.PID != p.PID {
				v.PPID = p.Parent.PID
			}
		}
		v.Spoofed = isSpoofed(v.CreatorPID, v.ClaimedPPID)
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].PID < out[j].PID })
	return out
}

// Alert is one flagged process from the event log.
type Alert struct {
	Time        time.Time   `json:"time"`
	Type        string      `json:"type"` // "start", "info" (already running) or "end"
	Score       int         `json:"score"`
	PID         int         `json:"pid"`
	Name        string      `json:"name"`
	Path        string      `json:"path"`
	CommandLine string      `json:"commandLine"`
	CmdSource   string      `json:"commandLineSource"`
	ParentName  string      `json:"parentName"`
	ParentPID   int         `json:"parentPid"`
	SHA256      string      `json:"sha256"`
	Detections  []Detection `json:"detections"`
	ExitCode    *int        `json:"exitCode"`
	End         time.Time   `json:"end"`
	CreatorPID  int         `json:"creatorPid"`
	CreatorName string      `json:"creatorName"`
	CreatorPath string      `json:"creatorPath"`
	Spoofed     bool        `json:"spoofed"`
}

// AlertList is what the GUI polls for the alerts tab.
type AlertList struct {
	State   string  `json:"state"` // a Status state, or "" when the log was read
	Message string  `json:"message"`
	Alerts  []Alert `json:"alerts"` // newest first
}

type rawEvent struct {
	Timestamp time.Time `json:"@timestamp"`
	Event     struct {
		Kind      string   `json:"kind"`
		Type      []string `json:"type"`
		RiskScore int      `json:"risk_score"`
	} `json:"event"`
	Process   rawProcess  `json:"process"`
	Proctrace rawAnalysis `json:"proctrace"`
}

// tailBytes is how much of the end of events.jsonl is read for alerts.
const tailBytes = 4 << 20

// ReadAlerts returns up to limit of the newest alerts in events.jsonl.
func ReadAlerts(dataDir string, limit int) AlertList {
	list := AlertList{Alerts: []Alert{}}
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	path := filepath.Join(dataDir, "events.jsonl")
	f, err := openShared(path)
	if err != nil {
		list.State, list.Message = describeReadError(err, dataDir, "events.jsonl")
		if errors.Is(err, fs.ErrNotExist) {
			list.Message = "No local event log (events.jsonl) in " + dataDir + ". In forward mode, alerts are sent to the collector instead."
		}
		return list
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil {
		list.State, list.Message = StateError, err.Error()
		return list
	}
	offset := max(fi.Size()-tailBytes, 0)
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		list.State, list.Message = StateError, err.Error()
		return list
	}
	data, err := io.ReadAll(io.LimitReader(f, tailBytes))
	if err != nil {
		list.State, list.Message = StateError, err.Error()
		return list
	}
	list.Alerts = parseAlerts(data, offset > 0, limit)
	return list
}

// parseAlerts picks alert events out of JSONL data, newest first. When
// partial is set the first line may be cut off and is skipped.
func parseAlerts(data []byte, partial bool, limit int) []Alert {
	lines := splitLines(data)
	if partial && len(lines) > 0 {
		lines = lines[1:]
	}
	out := []Alert{}
	for i := len(lines) - 1; i >= 0 && len(out) < limit; i-- {
		var ev rawEvent
		if json.Unmarshal(lines[i], &ev) != nil || ev.Event.Kind != "alert" {
			continue
		}
		a := Alert{
			Time:        ev.Timestamp,
			Score:       ev.Event.RiskScore,
			PID:         ev.Process.PID,
			Name:        ev.Process.Name,
			Path:        ev.Process.Executable,
			CommandLine: ev.Process.CommandLine,
			CmdSource:   ev.Proctrace.CmdSource,
			Detections:  ev.Proctrace.Detections,
			ExitCode:    ev.Process.ExitCode,
			End:         ev.Process.End,
			CreatorPID:  ev.Proctrace.CreatorPID,
			CreatorName: ev.Proctrace.CreatorName,
			CreatorPath: ev.Proctrace.CreatorPath,
		}
		if len(ev.Event.Type) > 0 {
			a.Type = ev.Event.Type[0]
		}
		if ev.Process.Parent != nil {
			a.ParentName, a.ParentPID = ev.Process.Parent.Name, ev.Process.Parent.PID
		}
		a.Spoofed = isSpoofed(a.CreatorPID, a.ParentPID)
		if ev.Process.Hash != nil {
			a.SHA256 = ev.Process.Hash.SHA256
		}
		if a.Detections == nil {
			a.Detections = []Detection{}
		}
		out = append(out, a)
	}
	return out
}

func splitLines(data []byte) [][]byte {
	var lines [][]byte
	start := 0
	for i, b := range data {
		if b == '\n' {
			if i > start {
				lines = append(lines, data[start:i])
			}
			start = i + 1
		}
	}
	if start < len(data) {
		lines = append(lines, data[start:])
	}
	return lines
}

func readFile(path string) ([]byte, error) {
	f, err := openShared(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, 64<<20))
}

func retryable(err error) bool {
	return err != nil && !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, fs.ErrPermission)
}

// describeReadError turns a read failure into a state and a message the
// user can act on.
func describeReadError(err error, dataDir, file string) (string, string) {
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return StateMissing, fmt.Sprintf("%s was not found in %s. Is the proctrace service installed and running (\"proctrace status\")? If the agent uses another data folder, set it in Settings.", file, dataDir)
	case errors.Is(err, fs.ErrPermission):
		return StateDenied, fmt.Sprintf("Windows denied access to %s. Add your account to the \"proctrace Viewers\" group (net localgroup \"proctrace Viewers\" %%USERNAME%% /add), then sign out and back in, and restart the agent.", dataDir)
	default:
		return StateError, fmt.Sprintf("Could not read %s: %v", file, err)
	}
}

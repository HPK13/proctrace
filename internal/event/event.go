// Package event defines the records proctrace produces.
//
// Field names follow the Elastic Common Schema (ECS) where an ECS field
// exists (process.*, event.*, host.*), so events can be ingested by Elastic,
// Wazuh, OpenSearch or Sentinel without a custom parser. Anything that is
// specific to proctrace lives under the "proctrace" key.
//
// The format is versioned (SchemaVersion, written as
// proctrace.schema_version) and documented in docs/schema.md, which is the
// contract for anything that reads proctrace output, including the GUI.
package event

import (
	"os"
	"runtime"
	"time"
)

// SchemaVersion is the version of the output format. Adding fields keeps
// the version; removing, renaming or changing the meaning of a field
// increments it. See docs/schema.md.
const SchemaVersion = 1

// Hash holds file hashes of a process image.
type Hash struct {
	SHA256 string `json:"sha256,omitempty"`
}

// PE holds metadata from a Windows executable's version resource (ECS
// process.pe.*). OriginalFileName is set by the publisher at build time and
// survives renaming the file, so it exposes renamed system tools.
type PE struct {
	OriginalFileName string `json:"original_file_name,omitempty"`
}

// CodeSignature is ECS process.code_signature.*. Reserved: filled in once
// Authenticode checks are implemented (see docs/schema.md).
type CodeSignature struct {
	Exists      bool   `json:"exists"`
	Trusted     bool   `json:"trusted"`
	SubjectName string `json:"subject_name,omitempty"`
	Status      string `json:"status,omitempty"`
}

// Parent is the subset of process fields recorded for a parent process.
type Parent struct {
	PID        int       `json:"pid"`
	Name       string    `json:"name,omitempty"`
	Executable string    `json:"executable,omitempty"`
	Start      time.Time `json:"start,omitzero"`
}

// Process describes one observed process (ECS process.*).
type Process struct {
	PID         int       `json:"pid"`
	Name        string    `json:"name"`
	Executable  string    `json:"executable,omitempty"`
	CommandLine string    `json:"command_line,omitempty"`
	Start       time.Time `json:"start,omitzero"`
	Hash        *Hash     `json:"hash,omitempty"`
	PE          *PE       `json:"pe,omitempty"`
	Parent      *Parent   `json:"parent,omitempty"`

	// Reserved for the ETW collector and signature checks; empty until then.
	End           time.Time      `json:"end,omitzero"`             // exit time
	ExitCode      *int           `json:"exit_code,omitempty"`      // exit status
	CodeSignature *CodeSignature `json:"code_signature,omitempty"` // Authenticode result

	// PPID is the parent PID as reported by the OS. It is not trusted on
	// its own: lineage.Link validates it and fills Parent.
	PPID int `json:"-"`
	// ParentStatus is set by lineage.Link (see lineage.Status* constants).
	ParentStatus string `json:"-"`

	// Creator* identify the process that really called CreateProcess, as
	// reported by the ETW collector (0 / "" when unknown). It differs from
	// PPID when the parent was spoofed. Written under proctrace.creator_*.
	CreatorPID        int    `json:"-"`
	CreatorName       string `json:"-"`
	CreatorExecutable string `json:"-"`

	// CommandLineSource says where CommandLine came from: "kernel" (recorded
	// when the process was created) or "process" (read from the running
	// process). Empty when there is no command line. Written under
	// proctrace.command_line_source.
	CommandLineSource string `json:"-"`
}

// Detection is one rule that matched a process.
type Detection struct {
	RuleID   string   `json:"rule_id"`
	Title    string   `json:"title"`
	Severity string   `json:"severity"`
	Score    int      `json:"score"`
	Attack   []string `json:"attack,omitempty"`
	Reason   string   `json:"reason"`
}

// Meta is the ECS event.* block.
type Meta struct {
	Kind      string   `json:"kind"`
	Category  []string `json:"category"`
	Type      []string `json:"type"`
	Action    string   `json:"action"`
	RiskScore int      `json:"risk_score"`
}

// Agent identifies the producer (ECS agent.*).
type Agent struct {
	Name    string `json:"name"`
	Type    string `json:"type"`
	Version string `json:"version"`
}

// OS is ECS host.os.*.
type OS struct {
	Type string `json:"type"`
}

// Host is ECS host.*.
type Host struct {
	Hostname string `json:"hostname"`
	OS       OS     `json:"os"`
}

// Analysis carries proctrace-specific results.
type Analysis struct {
	SchemaVersion int         `json:"schema_version"`
	ParentStatus  string      `json:"parent_status"`
	Detections    []Detection `json:"detections,omitempty"`

	// Creator* come from the ETW collector: the process that really created
	// this one. creator_pid differs from process.parent.pid when the parent
	// was spoofed (MITRE T1134.004).
	CreatorPID        int    `json:"creator_pid,omitempty"`
	CreatorName       string `json:"creator_name,omitempty"`
	CreatorExecutable string `json:"creator_executable,omitempty"`

	// CommandLineSource is "kernel" or "process"; absent when no command
	// line was captured (see docs/schema.md).
	CommandLineSource string `json:"command_line_source,omitempty"`
}

// NewAnalysis builds the proctrace block for p.
func NewAnalysis(p Process, dets []Detection) Analysis {
	return Analysis{
		SchemaVersion:     SchemaVersion,
		ParentStatus:      p.ParentStatus,
		Detections:        dets,
		CreatorPID:        p.CreatorPID,
		CreatorName:       p.CreatorName,
		CreatorExecutable: p.CreatorExecutable,
		CommandLineSource: p.CommandLineSource,
	}
}

// Event is one output record.
type Event struct {
	Timestamp time.Time `json:"@timestamp"`
	Agent     Agent     `json:"agent"`
	Host      Host      `json:"host"`
	Event     Meta      `json:"event"`
	Process   Process   `json:"process"`
	Proctrace Analysis  `json:"proctrace"`
}

// NewAgent returns the agent block for this build.
func NewAgent(version string) Agent {
	return Agent{Name: "proctrace", Type: "endpoint", Version: version}
}

// LocalHost returns the host block for the machine the agent runs on.
func LocalHost() Host {
	name, _ := os.Hostname()
	return Host{Hostname: name, OS: OS{Type: runtime.GOOS}}
}

// New builds an Event. initial marks processes that were already running
// when the agent started (ECS event.type "info") as opposed to newly
// started ones ("start").
func New(p Process, dets []Detection, score int, initial bool, host Host, version string) Event {
	meta := Meta{
		Kind:      "event",
		Category:  []string{"process"},
		Type:      []string{"start"},
		Action:    "process-started",
		RiskScore: score,
	}
	if initial {
		meta.Type = []string{"info"}
		meta.Action = "process-observed"
	}
	if len(dets) > 0 {
		meta.Kind = "alert"
	}
	return Event{
		Timestamp: time.Now().UTC(),
		Agent:     NewAgent(version),
		Host:      host,
		Event:     meta,
		Process:   p,
		Proctrace: NewAnalysis(p, dets),
	}
}

// NewEnd builds the event for a process that exited (ECS event.type "end").
// p.End and p.ExitCode are set when the collector knows them. dets and
// score repeat what the process was flagged for when it started.
func NewEnd(p Process, dets []Detection, score int, host Host, version string) Event {
	ev := New(p, dets, score, false, host, version)
	ev.Event.Type = []string{"end"}
	ev.Event.Action = "process-ended"
	return ev
}

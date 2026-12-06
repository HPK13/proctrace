package viewer

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var now = time.Date(2026, 12, 1, 0, 0, 10, 0, time.UTC)

// writeState writes a state.json like the agent does (see docs/schema.md).
func writeState(t *testing.T, dir string, generated time.Time, schema int) {
	t.Helper()
	st := map[string]any{
		"schema_version": schema,
		"generated_at":   generated,
		"agent":          map[string]any{"name": "proctrace", "version": "v0.5.0"},
		"host":           map[string]any{"hostname": "iworld"},
		"collector":      "etw",
		"scan_interval":  "2s",
		"summary":        map[string]any{"processes": 4, "alerting": 1, "max_score": 80},
		"processes": []any{
			entry(4, "System", 0, "no_parent", 0, nil),
			entry(100, "explorer.exe", 4, "verified", 0, nil),
			entry(200, "cmd.exe", 100, "verified", 666, []any{map[string]any{
				"rule_id": "PT-W016", "title": "Parent process spoofed", "severity": "high", "score": 80,
				"attack": []string{"T1134.004"}, "reason": "created by evil.exe (PID 666) but claims parent explorer.exe (PID 100)",
			}}),
			entry(300, "orphan.exe", 999, "parent_exited", 0, nil),
		},
	}
	data, err := json.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "state.json"), data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func entry(pid int, name string, ppid int, status string, creator int, dets []any) map[string]any {
	proc := map[string]any{"pid": pid, "name": name, "executable": `C:\Windows\` + name,
		"command_line": name + " /x", "hash": map[string]any{"sha256": strings.Repeat("a", 64)}}
	if ppid != 0 {
		proc["parent"] = map[string]any{"pid": ppid, "name": "parent"}
	}
	score := 0
	if dets != nil {
		score = 80
	}
	return map[string]any{"process": proc, "risk_score": score, "first_seen": now,
		"proctrace": map[string]any{"schema_version": 1, "parent_status": status, "detections": dets, "creator_pid": creator, "creator_name": "evil.exe"}}
}

func byPID(procs []Proc) map[int]Proc {
	m := map[int]Proc{}
	for _, p := range procs {
		m[p.PID] = p
	}
	return m
}

func TestReadStateOnline(t *testing.T) {
	dir := t.TempDir()
	writeState(t, dir, now.Add(-1*time.Second), 1)
	s := ReadState(dir, now)
	if s.Status.State != StateOnline || s.Status.Collector != "etw" || s.Status.Host != "iworld" || s.Status.AgentVersion != "v0.5.0" {
		t.Fatalf("status = %+v", s.Status)
	}
	if s.Status.SchemaWarning != "" {
		t.Fatalf("unexpected schema warning %q", s.Status.SchemaWarning)
	}
	if s.Summary.MaxScore != 80 || len(s.Processes) != 4 {
		t.Fatalf("summary %+v, %d processes", s.Summary, len(s.Processes))
	}
	p := byPID(s.Processes)
	if p[100].PPID != 4 || p[200].PPID != 100 {
		t.Fatalf("tree links: explorer→%d cmd→%d", p[100].PPID, p[200].PPID)
	}
	if p[300].PPID != 0 || p[300].ClaimedPPID != 999 {
		t.Fatalf("unverified parent must be a root, got PPID %d (claimed %d)", p[300].PPID, p[300].ClaimedPPID)
	}
	if !p[200].Spoofed || p[100].Spoofed {
		t.Fatalf("spoofed flags: cmd=%v explorer=%v", p[200].Spoofed, p[100].Spoofed)
	}
	if p[200].SHA256 == "" || len(p[200].Detections) != 1 || p[4].Detections == nil {
		t.Fatal("hash or detections missing (detections must be [] not null)")
	}
}

func TestReadStateStale(t *testing.T) {
	dir := t.TempDir()
	writeState(t, dir, now.Add(-2*time.Minute), 1)
	s := ReadState(dir, now)
	if s.Status.State != StateStale || !strings.Contains(s.Status.Message, "2m0s") {
		t.Fatalf("status = %+v", s.Status)
	}
	if len(s.Processes) == 0 {
		t.Fatal("stale data should still be shown")
	}
}

func TestReadStateNewerSchema(t *testing.T) {
	dir := t.TempDir()
	writeState(t, dir, now, 2)
	if s := ReadState(dir, now); s.Status.SchemaWarning == "" || s.Status.State != StateOnline {
		t.Fatalf("status = %+v", s.Status)
	}
}

func TestReadStateMissingAndInvalid(t *testing.T) {
	dir := t.TempDir()
	if s := ReadState(dir, now); s.Status.State != StateMissing || s.Processes == nil {
		t.Fatalf("missing: %+v (processes must be [] not null)", s.Status)
	}
	os.WriteFile(filepath.Join(dir, "state.json"), []byte("{not json"), 0o600)
	if s := ReadState(dir, now); s.Status.State != StateError {
		t.Fatalf("invalid: %+v", s.Status)
	}
}

func TestDescribeDenied(t *testing.T) {
	state, msg := describeReadError(&fs.PathError{Op: "open", Path: "x", Err: fs.ErrPermission}, `C:\data`, "state.json")
	if state != StateDenied || !strings.Contains(msg, "proctrace Viewers") {
		t.Fatalf("%s: %s", state, msg)
	}
}

func eventLine(kind string, pid int, typ string, score int) string {
	ev := map[string]any{
		"@timestamp": now.Add(time.Duration(pid) * time.Second),
		"event":      map[string]any{"kind": kind, "type": []string{typ}, "risk_score": score},
		"process":    map[string]any{"pid": pid, "name": fmt.Sprintf("p%d.exe", pid), "parent": map[string]any{"pid": 1, "name": "explorer.exe"}},
		"proctrace":  map[string]any{"schema_version": 1, "detections": []any{map[string]any{"rule_id": "PT-W013", "score": score}}},
	}
	b, _ := json.Marshal(ev)
	return string(b)
}

func TestReadAlerts(t *testing.T) {
	dir := t.TempDir()
	lines := []string{
		eventLine("event", 1, "info", 0),
		eventLine("alert", 2, "start", 30),
		eventLine("event", 3, "start", 0),
		eventLine("alert", 4, "end", 80),
		eventLine("alert", 5, "start", 75),
	}
	os.WriteFile(filepath.Join(dir, "events.jsonl"), []byte(strings.Join(lines, "\n")+"\n"), 0o600)

	l := ReadAlerts(dir, 2)
	if l.State != "" || len(l.Alerts) != 2 {
		t.Fatalf("got %+v", l)
	}
	if l.Alerts[0].PID != 5 || l.Alerts[1].PID != 4 || l.Alerts[1].Type != "end" {
		t.Fatalf("not newest first: %+v", l.Alerts)
	}
	if l.Alerts[0].ParentName != "explorer.exe" || len(l.Alerts[0].Detections) != 1 {
		t.Fatalf("fields: %+v", l.Alerts[0])
	}
}

func TestAlertCreator(t *testing.T) {
	line := `{"@timestamp":"2026-12-01T08:53:12Z","event":{"kind":"alert","type":["start"],"risk_score":80},` +
		`"process":{"pid":11684,"name":"MpSigStub.exe","parent":{"pid":22448,"name":"wuaucltcore.exe"}},` +
		`"proctrace":{"schema_version":1,"creator_pid":10844,"creator_name":"AM_Delta_Patch_1.463.542.0.exe",` +
		`"creator_executable":"C:\\Windows\\SoftwareDistribution\\Download\\Install\\AM_Delta_Patch_1.463.542.0.exe"}}`
	same := `{"@timestamp":"2026-12-01T08:53:13Z","event":{"kind":"alert","type":["start"],"risk_score":30},` +
		`"process":{"pid":7,"name":"a.exe","parent":{"pid":100,"name":"explorer.exe"}},"proctrace":{"schema_version":1,"creator_pid":100}}`
	got := parseAlerts([]byte(line+"\n"+same+"\n"), false, 10)
	if len(got) != 2 {
		t.Fatalf("got %+v", got)
	}
	if got[0].Spoofed {
		t.Errorf("creator equal to parent marked spoofed: %+v", got[0])
	}
	a := got[1]
	if !a.Spoofed || a.CreatorPID != 10844 || a.CreatorName != "AM_Delta_Patch_1.463.542.0.exe" ||
		!strings.HasSuffix(a.CreatorPath, `\AM_Delta_Patch_1.463.542.0.exe`) {
		t.Errorf("creator fields: %+v", a)
	}
}

func TestParseAlertsSkipsCutFirstLine(t *testing.T) {
	data := []byte(`ated","risk_score":99}}` + "\n" + eventLine("alert", 7, "start", 60) + "\n")
	got := parseAlerts(data, true, 10)
	if len(got) != 1 || got[0].PID != 7 {
		t.Fatalf("got %+v", got)
	}
}

func TestReadAlertsMissingLog(t *testing.T) {
	l := ReadAlerts(t.TempDir(), 10)
	if l.State != StateMissing || !strings.Contains(l.Message, "forward mode") || l.Alerts == nil {
		t.Fatalf("got %+v", l)
	}
}

func TestSettings(t *testing.T) {
	path := filepath.Join(t.TempDir(), "proctrace-ui", "settings.json")
	if s := LoadSettings(path); s != DefaultSettings() {
		t.Fatalf("defaults: %+v", s)
	}
	want := Settings{DataDir: filepath.Join(t.TempDir(), "data"), MinScore: 30, PollSeconds: 5}
	if _, err := SaveSettings(path, want); err != nil {
		t.Fatal(err)
	}
	if got := LoadSettings(path); got != want {
		t.Fatalf("round trip: %+v", got)
	}
	for _, bad := range []Settings{
		{DataDir: "relative", MinScore: 50, PollSeconds: 2},
		{DataDir: "", MinScore: 50, PollSeconds: 2},
		{DataDir: want.DataDir, MinScore: 101, PollSeconds: 2},
		{DataDir: want.DataDir, MinScore: 50, PollSeconds: 0},
	} {
		if _, err := SaveSettings(path, bad); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
	os.WriteFile(path, []byte("garbage"), 0o600)
	if s := LoadSettings(path); s != DefaultSettings() {
		t.Fatalf("invalid file should give defaults, got %+v", s)
	}
}

func TestLinks(t *testing.T) {
	if u, err := VirusTotalURL(strings.Repeat("AB", 32)); err != nil || u != "https://www.virustotal.com/gui/file/"+strings.Repeat("ab", 32) {
		t.Fatalf("%s %v", u, err)
	}
	if u, err := AttackURL("T1059.001"); err != nil || u != "https://attack.mitre.org/techniques/T1059/001/" {
		t.Fatalf("%s %v", u, err)
	}
	for _, bad := range []string{"", "https://evil.example", "T1059;rm", "javascript:alert(1)", strings.Repeat("a", 63)} {
		if _, err := VirusTotalURL(bad); err == nil {
			t.Errorf("VirusTotalURL accepted %q", bad)
		}
		if _, err := AttackURL(bad); err == nil {
			t.Errorf("AttackURL accepted %q", bad)
		}
	}
}

func TestCommandLineSource(t *testing.T) {
	line := `{"@timestamp":"2026-12-06T06:39:20Z","event":{"kind":"alert","type":["start"],"risk_score":75},` +
		`"process":{"pid":16192,"name":"schtasks.exe","command_line":"schtasks /create /tn x"},` +
		`"proctrace":{"schema_version":1,"command_line_source":"kernel"}}`
	old := `{"@timestamp":"2026-12-06T06:39:21Z","event":{"kind":"alert","type":["start"],"risk_score":50},` +
		`"process":{"pid":7,"name":"a.exe"},"proctrace":{"schema_version":1}}`
	got := parseAlerts([]byte(line+"\n"+old+"\n"), false, 10)
	if len(got) != 2 {
		t.Fatalf("got %+v", got)
	}
	if got[1].CmdSource != "kernel" {
		t.Errorf("source not read: %+v", got[1])
	}
	if got[0].CmdSource != "" {
		t.Errorf("missing source should stay empty (older agents): %+v", got[0])
	}
}

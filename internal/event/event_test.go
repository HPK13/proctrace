package event

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestEventCarriesSchemaVersion(t *testing.T) {
	b, err := json.Marshal(New(Process{PID: 1, Name: "x"}, nil, 0, false, Host{}, "test"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"schema_version":1`) {
		t.Fatalf("schema_version missing: %s", b)
	}
	// Reserved fields stay out of the output until something fills them.
	for _, f := range []string{`"end"`, `"exit_code"`, `"code_signature"`, `"creator_pid"`} {
		if strings.Contains(string(b), f) {
			t.Errorf("unset reserved field %s present: %s", f, b)
		}
	}
}

func TestEndEventAndCreator(t *testing.T) {
	code := 3
	p := Process{PID: 9, Name: "x.exe", ExitCode: &code, CreatorPID: 7, CreatorName: "evil.exe", CommandLine: "x.exe /y", CommandLineSource: "kernel"}
	b, err := json.Marshal(NewEnd(p, nil, 0, Host{}, "test"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"type":["end"]`, `"action":"process-ended"`, `"exit_code":3`, `"creator_pid":7`, `"creator_name":"evil.exe"`, `"command_line_source":"kernel"`} {
		if !strings.Contains(string(b), want) {
			t.Errorf("missing %s in %s", want, b)
		}
	}
}

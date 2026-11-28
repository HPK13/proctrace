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

package demo

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestDNSForwarderDemoEngine(t *testing.T) {
	eng := NewEngine()
	_ = eng.Execute(Request{Domain: "store.jmjlabs.io", QType: "A"})
	raw := eng.DispatchJSON(`{"domain":"store.jmjlabs.io","qtype":"A","advance_sec":20}`)

	var res Response
	if err := json.Unmarshal([]byte(raw), &res); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if res.Source != "CACHE_HIT" || len(res.Message.Answers) != 1 || res.Message.Answers[0].TTL != 100 {
		t.Fatalf("expected CACHE_HIT with TTL=100, got source=%s ans=%+v", res.Source, res.Message.Answers)
	}

	var buf bytes.Buffer
	if err := RunCLI(&buf); err != nil {
		t.Fatalf("RunCLI: %v", err)
	}
	if !strings.Contains(buf.String(), "LOCAL_OVERRIDE") {
		t.Fatalf("expected LOCAL_OVERRIDE in CLI output")
	}
}

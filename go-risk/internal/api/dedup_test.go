package api

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func workflowBody(t *testing.T, edi, mode, tenant string, extra map[string]any) string {
	t.Helper()
	body := map[string]any{"edi": edi, "claimType": "837P", "duplicateCheck": mode, "tenantId": tenant}
	for k, v := range extra {
		body[k] = v
	}
	raw, _ := json.Marshal(body)
	return string(raw)
}

func failed(result any) map[string]bool {
	out := map[string]bool{}
	for _, f := range obj(result)["findings"].([]any) {
		if obj(f)["status"] == "FAIL" {
			out[obj(f)["ruleId"].(string)] = true
		}
	}
	return out
}

func TestDuplicateRecordThenCheck(t *testing.T) {
	t.Setenv("CLAIMSHIELD_DEDUP_DB", filepath.Join(t.TempDir(), "dedup.sqlite"))
	samples := repoSamples(t)
	raw, err := os.ReadFile(filepath.Join(samples, "professional_837.edi"))
	if err != nil {
		t.Fatal(err)
	}
	edi := string(raw)
	s := newServer(t, samples)
	process := func(edi, mode, tenant string, extra map[string]any) any {
		r := call(t, s, "POST", "/api/v1/workflow/837/process", workflowBody(t, edi, mode, tenant, extra))
		if r.status != 200 {
			t.Fatalf("%s: status %d %v", mode, r.status, r.body)
		}
		return r.body
	}

	rejected := process(edi, "record", "tenant-a", map[string]any{"maxCharge": 1})
	if obj(obj(rejected)["duplicateCheck"])["recorded"] != false {
		t.Fatal("rejected file was recorded")
	}
	first := process(edi, "record", "tenant-a", nil)
	if check := obj(obj(first)["duplicateCheck"]); check["recorded"] != true || check["mode"] != "record" {
		t.Fatalf("first submission: %v", check)
	}
	again := process(edi, "check", "tenant-a", nil)
	if f := failed(again); !f["X12.DUPLICATE.INTERCHANGE"] || !f["CLAIM.DUPLICATE.EXACT"] {
		t.Fatalf("resend not flagged: %v", f)
	}
	resend := strings.ReplaceAll(strings.Replace(edi, "*000000001*", "*000000777*", 1), "IEA*1*000000001", "IEA*1*000000777")
	if f := failed(process(resend, "check", "tenant-a", nil)); f["X12.DUPLICATE.INTERCHANGE"] || !f["CLAIM.DUPLICATE.EXACT"] {
		t.Fatalf("new envelope: %v", f)
	}
	if f := failed(process(edi, "check", "tenant-b", nil)); len(f) != 0 {
		t.Fatalf("tenant isolation: %v", f)
	}
	bad := call(t, s, "POST", "/api/v1/workflow/837/process", `{"edi":"x","duplicateCheck":"maybe"}`)
	if bad.status != 422 {
		t.Fatalf("invalid mode: %d", bad.status)
	}
	if s.registry != nil {
		s.registry.Close()
	}
}

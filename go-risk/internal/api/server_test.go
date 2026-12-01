package api

// Go ports of the HTTP-level python-risk tests: test_client_demo.py, test_samples.py,
// test_sample_dropdown.py, test_six_client_fixes.py and the API part of test_investigation.py.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"claimshield/gorisk/internal/risk"
)

func repoSamples(t *testing.T) string {
	t.Helper()
	dir, _ := os.Getwd()
	for {
		if info, err := os.Stat(filepath.Join(dir, "samples")); err == nil && info.IsDir() {
			return filepath.Join(dir, "samples")
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("samples folder not found")
		}
		dir = parent
	}
}

func newServer(t *testing.T, samples string) *Server {
	t.Helper()
	s, err := New(samples)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

type response struct {
	status int
	header http.Header
	body   any
}

func call(t *testing.T, s *Server, method, path, body string) response {
	t.Helper()
	var reader *bytes.Reader
	if body != "" {
		reader = bytes.NewReader([]byte(body))
	} else {
		reader = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, path, reader)
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	parsed, err := decodeJSON(rec.Body.Bytes())
	if err != nil {
		t.Fatalf("%s %s returned non-JSON %q", method, path, rec.Body.String())
	}
	return response{status: rec.Code, header: rec.Header(), body: parsed}
}

func obj(v any) risk.M { return v.(risk.M) }

func TestClientScenariosComplete(t *testing.T) {
	s := newServer(t, repoSamples(t))
	for _, id := range []string{"compromised-api", "legitimate", "credential-abuse"} {
		r := call(t, s, "POST", "/api/v1/demo/run/"+id, "")
		if r.status != 200 {
			t.Fatalf("%s: %d %v", id, r.status, r.body)
		}
		data := obj(r.body)
		if obj(data["claim"])["transactionId"] == nil || len(obj(data["incident"])["linkedEvents"].([]any)) == 0 || obj(data["verification"])["valid"] != true {
			t.Fatalf("%s: incomplete demo result", id)
		}
		bundleID := obj(data["evidence"])["bundleId"].(string)
		if obj(call(t, s, "POST", "/api/v1/evidence/"+bundleID+"/verify", "").body)["valid"] != true {
			t.Errorf("%s: stored bundle does not verify", id)
		}
		tamper := obj(call(t, s, "POST", "/api/v1/demo/verify-tamper/"+bundleID, "").body)
		if tamper["originalValid"] != true || tamper["tamperedValid"] != false {
			t.Errorf("%s: tamper proof %v", id, tamper)
		}
	}
	if call(t, s, "POST", "/api/v1/demo/run/unknown", "").status != 404 {
		t.Error("unknown scenario must 404")
	}
	safe := obj(call(t, s, "POST", "/api/v1/demo/run/legitimate", "").body)
	risky := obj(call(t, s, "POST", "/api/v1/demo/run/compromised-api", "").body)
	score := func(d risk.M) float64 {
		f, _ := obj(obj(d["incident"])["cloudThreat"])["score"].(json.Number).Float64()
		return f
	}
	if !(score(safe) < score(risky)) {
		t.Error("legitimate scenario must have lower cloud risk")
	}
}

func TestDuplicateScenarioUsesSampleClaimID(t *testing.T) {
	s := newServer(t, repoSamples(t))
	r := obj(call(t, s, "POST", "/api/v1/demo/run/compromised-api", "").body)
	claim := obj(r["claim"])
	id := claim["transactionId"]
	if obj(r["scenario"])["priorClaimIds"].([]any)[0] != id {
		t.Error("prior claim id must be the sample's CLM01")
	}
	risk := obj(claim["riskAssessment"])
	if risk["signals"].([]any)[0] != "DUPLICATE_CLAIM_ID" || obj(claim["decision"])["action"] != "QUARANTINE" || risk["score"].(interface{ String() string }).String() != "0.75" {
		t.Errorf("unexpected claim assessment: %v", claim)
	}
	incident := obj(r["incident"])
	if incident["transactionId"] != id || obj(obj(incident["linkedEvents"].([]any)[0])["attributes"])["claimId"] != id {
		t.Error("incident must link to the claim id")
	}
}

func TestExternalVerificationNeedsOnlyBundleAndPublicKey(t *testing.T) {
	s := newServer(t, repoSamples(t))
	bundle := obj(obj(call(t, s, "POST", "/api/v1/demo/run/compromised-api", "").body)["evidence"])
	pub, _ := base64.StdEncoding.DecodeString(obj(call(t, s, "GET", "/api/v1/evidence/public-key", "").body)["publicKey"].(string))
	if !risk.VerifyBundle(bundle, pub, nil) {
		t.Fatal("bundle must verify with the published key")
	}
	wrong, _, _ := ed25519.GenerateKey(rand.Reader)
	if risk.VerifyBundle(bundle, wrong, nil) {
		t.Error("bundle must not verify with another key")
	}
	if bundle["verificationAlgorithm"] != "Ed25519" || strings.Contains(strings.ToLower(string(risk.Canonical(bundle))), "secret") {
		t.Error("bundle must be public-key verifiable and secret-free")
	}
	changed := risk.DeepCopy(bundle).(risk.M)
	obj(obj(obj(changed["payload"])["evidence"])["linkedEvents"].([]any)[0])["attributes"].(risk.M)["apiCallCount"] = 0
	if risk.VerifyBundle(changed, nil, nil) {
		t.Error("Merkle payload change must be detected")
	}
}

func TestChainLinksBundlesFromSameTenant(t *testing.T) {
	s := newServer(t, repoSamples(t))
	a := obj(obj(call(t, s, "POST", "/api/v1/demo/run/legitimate", "").body)["evidence"])
	b := obj(obj(call(t, s, "POST", "/api/v1/demo/run/credential-abuse", "").body)["evidence"])
	if obj(b["payload"])["previousBundleHash"] != risk.BundleHash(a) {
		t.Fatal("bundle must chain to the previous tenant bundle")
	}
	if !risk.VerifyBundle(b, s.PublicKey(), a) {
		t.Error("chain must verify")
	}
	if obj(call(t, s, "POST", "/api/v1/evidence/"+b["bundleId"].(string)+"/verify", "").body)["chainValid"] != true {
		t.Error("server must report chainValid")
	}
	broken := risk.DeepCopy(a).(risk.M)
	broken["signature"] = "INVALID"
	if risk.VerifyBundle(b, s.PublicKey(), broken) {
		t.Error("broken predecessor must fail")
	}
}

func TestHTTPIntegration(t *testing.T) {
	s := newServer(t, repoSamples(t))
	ev := call(t, s, "POST", "/api/v1/telemetry/events", `{"tenantId":"integration","eventType":"API_ACCESS","timestamp":"2026-10-10T12:00:00Z","principalId":"s","resourceId":"claims-api","attributes":{"claimId":"CI1","apiCallCount":150}}`)
	if ev.status != 200 {
		t.Fatalf("telemetry: %d %v", ev.status, ev.body)
	}
	incident := obj(call(t, s, "POST", "/api/v1/incidents/correlate", `{"tenantId":"integration","transactionId":"CI1","decision":{"action":"QUARANTINE"}}`).body)
	if len(incident["linkedEvents"].([]any)) != 1 {
		t.Fatal("incident must link the event")
	}
	id := incident["incidentId"].(string)
	if call(t, s, "GET", "/api/v1/explanations/"+id, "").status != 200 {
		t.Error("explanation")
	}
	bundle := obj(call(t, s, "POST", "/api/v1/evidence/"+id+"/bundles", "").body)
	if obj(call(t, s, "POST", "/api/v1/evidence/"+bundle["bundleId"].(string)+"/verify", "").body)["valid"] != true {
		t.Error("bundle verify")
	}
	if len(call(t, s, "GET", "/api/v1/incidents/"+id+"/timeline", "").body.([]any)) != 1 {
		t.Error("timeline")
	}
	if len(call(t, s, "GET", "/api/v1/telemetry/events?tenantId=integration", "").body.([]any)) != 1 {
		t.Error("list events")
	}
	if r := call(t, s, "POST", "/api/v1/counterfactuals/"+id+"/simulate", `{"removeSignal":"high_api_velocity"}`); r.status != 422 {
		t.Errorf("unauthorized counterfactual: %d", r.status)
	}
	if r := call(t, s, "POST", "/api/v1/counterfactuals/"+id+"/simulate", `{"removeSignal":"high_api_velocity","authorized":true}`); r.status != 200 {
		t.Errorf("authorized counterfactual: %d %v", r.status, r.body)
	}
}

func TestValidationErrors(t *testing.T) {
	s := newServer(t, repoSamples(t))
	checks := []struct {
		method, path, body string
		status             int
	}{
		{"POST", "/api/v1/compliance/837/evaluate", `{}`, 422},
		{"POST", "/api/v1/compliance/837/evaluate", `{"edi":"x","claimType":"837D"}`, 422},
		{"POST", "/api/v1/workflow/837/process", `{"edi":"x","claimType":"837D"}`, 422},
		{"POST", "/api/v1/workflow/837/process", `{"edi":"x","maxCharge":-1}`, 422},
		{"POST", "/api/v1/workflow/837/process", `not json`, 422},
		{"POST", "/api/v1/telemetry/events", `{"tenantId":"t","eventType":"e","timestamp":"bad","principalId":"p","resourceId":"r"}`, 422},
		{"GET", "/api/v1/telemetry/events", ``, 422},
		{"GET", "/api/v1/incidents/INC-NOPE", ``, 404},
		{"GET", "/api/v1/evidence/EVB-NOPE", ``, 404},
		{"GET", "/no/such/route", ``, 404},
		{"POST", "/health", ``, 405},
	}
	for _, c := range checks {
		r := call(t, s, c.method, c.path, c.body)
		if r.status != c.status {
			t.Errorf("%s %s: got %d want %d (%v)", c.method, c.path, r.status, c.status, r.body)
		}
		if _, ok := obj(r.body)["detail"]; !ok {
			t.Errorf("%s %s: error body must carry detail", c.method, c.path)
		}
	}
	health := obj(call(t, s, "GET", "/health", "").body)
	if health["status"] != "ok" || health["engine"] != "go" {
		t.Errorf("health: %v", health)
	}
}

// ---- test_samples.py / test_sample_dropdown.py ----

func TestSamples(t *testing.T) {
	s := newServer(t, repoSamples(t))
	list := call(t, s, "GET", "/api/v1/samples/837", "")
	found := false
	for _, e := range list.body.([]any) {
		found = found || (obj(e)["claimType"] == "837I" && obj(e)["available"] == true)
	}
	if list.status != 200 || !found {
		t.Error("sample list must include an 837I sample")
	}
	inst := call(t, s, "GET", "/api/v1/samples/837/837I", "")
	if inst.status != 200 || !strings.Contains(obj(inst.body)["edi"].(string), "005010X223A2") || inst.header.Get("Cache-Control") != "no-store" {
		t.Error("institutional sample payload")
	}
}

func TestSamplesReloadAndDropdown(t *testing.T) {
	dir := t.TempDir()
	s := newServer(t, dir)
	if call(t, s, "GET", "/api/v1/samples/837/837P", "").status != 404 || call(t, s, "GET", "/api/v1/samples/837/other", "").status != 404 {
		t.Error("missing and unknown samples must 404")
	}
	write := func(name, text string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("professional_837.edi", "CLM*ONE~")
	if obj(call(t, s, "GET", "/api/v1/samples/837/837P", "").body)["edi"] != "CLM*ONE~" {
		t.Error("first read")
	}
	write("professional_837.edi", "CLM*TWO~")
	if obj(call(t, s, "GET", "/api/v1/samples/837/837P", "").body)["edi"] != "CLM*TWO~" {
		t.Error("sample must be re-read on every request")
	}
	write("professional_837.edi", "ST*837*0001*005010X222A1~")
	write("professional_837_demo_fail.edi", "ST*837*0001*005010X222A1~")
	write("institutional_837.edi", "ST*837*0001*005010X223A2~")
	write("notes.txt", "not an EDI file")
	rows := call(t, s, "GET", "/api/v1/samples/837", "").body.([]any)
	kinds := map[any]bool{}
	for _, r := range rows {
		kinds[obj(r)["claimType"]] = true
	}
	if len(rows) != 3 || len(kinds) != 2 || !kinds["837P"] || !kinds["837I"] {
		t.Errorf("dropdown rows: %v", rows)
	}
	if call(t, s, "GET", "/api/v1/samples/837/file/professional_837_demo_fail.edi", "").status != 200 ||
		call(t, s, "GET", "/api/v1/samples/837/file/notes.txt", "").status != 404 ||
		call(t, s, "GET", "/api/v1/samples/837/file/..%2Fnotes.txt", "").status != 404 {
		t.Error("only enumerated .edi files may be served")
	}
}
